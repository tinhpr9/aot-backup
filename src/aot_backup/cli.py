"""Command-line interface (CLI) for aotbackup engine."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any

from aot_backup.concurrency import OperationManager, validate_operation_id
from aot_backup.contract import build_envelope, to_json
from aot_backup.errors import (
    AotBackupError,
    InvalidProfileError,
    ReasonCode,
)
from aot_backup.profile import canonicalize_profile
from aot_backup.providers.native import NativeTarProvider
from aot_backup.providers.neo import (
    NeoBackupProvider,
)
from aot_backup.version import get_version_info


def create_parser() -> argparse.ArgumentParser:
    common_p = argparse.ArgumentParser(add_help=False)
    common_p.add_argument("--json", action="store_true", default=True, help="Emit output as JSON envelope")

    parser = argparse.ArgumentParser(
        prog="aotbackup",
        description="Standalone Android backup/restore engine CLI",
        parents=[common_p],
        add_help=True,
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # version
    subparsers.add_parser("version", parents=[common_p], help="Show version information")

    # backup
    backup_p = subparsers.add_parser("backup", parents=[common_p], help="Perform or dry-run backup")
    backup_p.add_argument("--operation-id", type=str, default="op-default-backup", help="Unique operation ID")
    backup_p.add_argument("--profile", type=str, help="Path to package profile JSON")
    backup_p.add_argument("--provider", type=str, choices=["neo", "native"], default="neo", help="Backup provider backend")
    backup_p.add_argument("--dry-run", action="store_true", help="Validate without executing mutations")

    # restore
    restore_p = subparsers.add_parser("restore", parents=[common_p], help="Perform or dry-run restore")
    restore_p.add_argument("--operation-id", type=str, default="op-default-restore", help="Unique operation ID")
    restore_p.add_argument("--snapshot-id", type=str, help="Snapshot ID to restore")
    restore_p.add_argument("--packages", nargs="+", help="Specific packages to restore")
    restore_p.add_argument("--resume", action="store_true", help="Resume and verify a pending self-restore handoff")
    restore_p.add_argument("--dry-run", action="store_true", help="Validate without executing mutations")

    # verify
    verify_p = subparsers.add_parser("verify", parents=[common_p], help="Verify snapshot or engine integrity")
    verify_p.add_argument("--snapshot-id", type=str, help="Snapshot ID to verify")
    verify_p.add_argument("--dry-run", action="store_true", help="Validate without executing mutations")

    # status
    status_p = subparsers.add_parser("status", parents=[common_p], help="Query operation status")
    status_p.add_argument("--operation-id", type=str, required=True, help="Operation ID to query")

    return parser


def run_cli(args: list[str] | None = None) -> tuple[int, str]:
    """Execute CLI and return exit code and formatted JSON envelope string."""
    parser = create_parser()
    try:
        parsed = parser.parse_args(args)
    except SystemExit:
        envelope = build_envelope(
            operation="unknown",
            operation_id="op-error",
            state="REJECTED",
            reason=ReasonCode.INVALID_INPUT.value,
            snapshot_id=None,
            details={"error": "Invalid CLI command or arguments"},
        )
        return 1, to_json(envelope)

    command = parsed.command

    if command == "version":
        version_info = get_version_info()
        envelope = build_envelope(
            operation="version",
            operation_id="op-version",
            state="SUCCEEDED",
            reason=ReasonCode.SUCCESS.value,
            snapshot_id=None,
            details=version_info,
        )
        return 0, to_json(envelope)

    elif command == "backup":
        op_id = parsed.operation_id
        if not validate_operation_id(op_id):
            envelope = build_envelope(
                operation="backup",
                operation_id="op-error",
                state="REJECTED",
                reason=ReasonCode.INVALID_INPUT.value,
                snapshot_id=None,
                details={"error": f"Invalid operation_id format: '{op_id}'"},
            )
            return 1, to_json(envelope)

        if not parsed.profile:
            envelope = build_envelope(
                operation="backup",
                operation_id=op_id,
                state="REJECTED",
                reason=ReasonCode.INVALID_INPUT.value,
                snapshot_id=None,
                details={"error": "Missing required --profile argument"},
            )
            return 1, to_json(envelope)

        profile_path = Path(parsed.profile)
        if not profile_path.is_file():
            envelope = build_envelope(
                operation="backup",
                operation_id=op_id,
                state="REJECTED",
                reason=ReasonCode.INVALID_PROFILE.value,
                snapshot_id=None,
                details={"error": f"Profile file not found: {parsed.profile}"},
            )
            return 1, to_json(envelope)

        try:
            profile_data = json.loads(profile_path.read_text(encoding="utf-8"))
            canonical = canonicalize_profile(profile_data)
        except (json.JSONDecodeError, InvalidProfileError, Exception) as e:
            envelope = build_envelope(
                operation="backup",
                operation_id=op_id,
                state="REJECTED",
                reason=ReasonCode.INVALID_PROFILE.value,
                snapshot_id=None,
                details={"error": str(e)},
            )
            return 1, to_json(envelope)

        # Dry-run validation path
        if parsed.dry_run:
            envelope = build_envelope(
                operation="backup",
                operation_id=op_id,
                state="SUCCEEDED",
                reason=ReasonCode.SUCCESS.value,
                snapshot_id="snap-dryrun-001",
                details={
                    "dry_run": True,
                    "app_count": len(canonical["packages"]),
                    "packages": canonical["packages"],
                    "milestone": "M1",
                },
            )
            return 0, to_json(envelope)

        # Real production backup path via Neo Backup Provider
        manager = OperationManager()
        try:
            manager.start_operation(op_id, "backup")
        except AotBackupError as ce:
            envelope = build_envelope(
                operation="backup",
                operation_id=op_id,
                state=ce.state,
                reason=ce.reason.value,
                snapshot_id=None,
                details=ce.details,
            )
            return 1, to_json(envelope)

        provider_choice = getattr(parsed, "provider", "neo") or "neo"
        provider: Any
        if provider_choice == "native":
            provider = NativeTarProvider()
        else:
            provider = NeoBackupProvider()

        try:
            backup_result = provider.execute_backup(
                operation_id=op_id,
                packages=canonical["packages"],
                profile_path=profile_path,
            )
            snapshot_id = f"snap-{op_id}"
            manager.finish_operation(
                op_id,
                state="SUCCEEDED",
                reason=ReasonCode.SUCCESS.value,
                details={"snapshot_id": snapshot_id, **backup_result},
            )
            envelope = build_envelope(
                operation="backup",
                operation_id=op_id,
                state="SUCCEEDED",
                reason=ReasonCode.SUCCESS.value,
                snapshot_id=snapshot_id,
                details={
                    "dry_run": False,
                    "app_count": len(canonical["packages"]),
                    "packages": canonical["packages"],
                    **backup_result,
                },
            )
            return 0, to_json(envelope)
        except AotBackupError as be:
            manager.finish_operation(
                op_id,
                state=be.state,
                reason=be.reason.value,
                details=be.details,
            )
            envelope = build_envelope(
                operation="backup",
                operation_id=op_id,
                state=be.state,
                reason=be.reason.value,
                snapshot_id=None,
                details=be.details,
            )
            return 1, to_json(envelope)
        except Exception as unhandled:
            manager.finish_operation(
                op_id,
                state="FAILED",
                reason=ReasonCode.INTERNAL_ERROR.value,
                details={"error": str(unhandled)},
            )
            envelope = build_envelope(
                operation="backup",
                operation_id=op_id,
                state="FAILED",
                reason=ReasonCode.INTERNAL_ERROR.value,
                snapshot_id=None,
                details={"error": str(unhandled)},
            )
            return 1, to_json(envelope)

    elif command == "restore":
        op_id = parsed.operation_id
        if not validate_operation_id(op_id):
            envelope = build_envelope(
                operation="restore",
                operation_id="op-error",
                state="REJECTED",
                reason=ReasonCode.INVALID_INPUT.value,
                snapshot_id=None,
                details={"error": f"Invalid operation_id format: '{op_id}'"},
            )
            return 1, to_json(envelope)

        if getattr(parsed, "resume", False):
            from aot_backup.handoff import TermuxHandoffEngine
            handoff_engine = TermuxHandoffEngine()
            manager = OperationManager()
            try:
                resume_res = handoff_engine.resume_handoff(op_id)
                manager.finish_operation(
                    op_id,
                    state="SUCCEEDED",
                    reason=ReasonCode.SUCCESS.value,
                    details=resume_res,
                )
                envelope = build_envelope(
                    operation="restore",
                    operation_id=op_id,
                    state="SUCCEEDED",
                    reason=ReasonCode.SUCCESS.value,
                    snapshot_id=resume_res.get("snapshot_id"),
                    details=resume_res,
                )
                return 0, to_json(envelope)
            except AotBackupError as he:
                envelope = build_envelope(
                    operation="restore",
                    operation_id=op_id,
                    state=he.state,
                    reason=he.reason.value,
                    snapshot_id=None,
                    details=he.details,
                )
                return 1, to_json(envelope)

        if not parsed.snapshot_id:
            envelope = build_envelope(
                operation="restore",
                operation_id=op_id,
                state="REJECTED",
                reason=ReasonCode.INVALID_INPUT.value,
                snapshot_id=None,
                details={"error": "Missing required --snapshot-id argument"},
            )
            return 1, to_json(envelope)

        if parsed.dry_run:
            envelope = build_envelope(
                operation="restore",
                operation_id=op_id,
                state="SUCCEEDED",
                reason=ReasonCode.SUCCESS.value,
                snapshot_id=parsed.snapshot_id,
                details={
                    "dry_run": True,
                    "snapshot_id": parsed.snapshot_id,
                    "milestone": "M4",
                },
            )
            return 0, to_json(envelope)

        manager = OperationManager()
        try:
            manager.start_operation(op_id, "restore")
        except AotBackupError as ce:
            envelope = build_envelope(
                operation="restore",
                operation_id=op_id,
                state=ce.state,
                reason=ce.reason.value,
                snapshot_id=parsed.snapshot_id,
                details=ce.details,
            )
            return 1, to_json(envelope)

        from aot_backup.restore import SafeRestoreEngine
        engine = SafeRestoreEngine()
        try:
            restore_result = engine.execute_restore(
                operation_id=op_id,
                snapshot_id=parsed.snapshot_id,
                packages=parsed.packages,
            )
            manager.finish_operation(
                op_id,
                state="SUCCEEDED",
                reason=ReasonCode.SUCCESS.value,
                details=restore_result,
            )
            envelope = build_envelope(
                operation="restore",
                operation_id=op_id,
                state="SUCCEEDED",
                reason=ReasonCode.SUCCESS.value,
                snapshot_id=parsed.snapshot_id,
                details=restore_result,
            )
            return 0, to_json(envelope)
        except AotBackupError as re:
            manager.finish_operation(
                op_id,
                state=re.state,
                reason=re.reason.value,
                details=re.details,
            )
            envelope = build_envelope(
                operation="restore",
                operation_id=op_id,
                state=re.state,
                reason=re.reason.value,
                snapshot_id=parsed.snapshot_id,
                details=re.details,
            )
            return 1, to_json(envelope)
        except Exception as unhandled:
            manager.finish_operation(
                op_id,
                state="FAILED",
                reason=ReasonCode.INTERNAL_ERROR.value,
                details={"error": str(unhandled)},
            )
            envelope = build_envelope(
                operation="restore",
                operation_id=op_id,
                state="FAILED",
                reason=ReasonCode.INTERNAL_ERROR.value,
                snapshot_id=parsed.snapshot_id,
                details={"error": str(unhandled)},
            )
            return 1, to_json(envelope)

    elif command == "verify":
        if not parsed.snapshot_id:
            envelope = build_envelope(
                operation="verify",
                operation_id="op-verify",
                state="FAILED",
                reason=ReasonCode.INVALID_INPUT.value,
                snapshot_id=None,
                details={"error": "Missing required --snapshot-id argument"},
            )
            return 1, to_json(envelope)

        if parsed.dry_run:
            envelope = build_envelope(
                operation="verify",
                operation_id="op-verify",
                state="SUCCEEDED",
                reason=ReasonCode.SUCCESS.value,
                snapshot_id=parsed.snapshot_id,
                details={"dry_run": True, "milestone": "M2"},
            )
            return 0, to_json(envelope)

        from aot_backup.verify import SnapshotVerifier
        verifier = SnapshotVerifier()
        is_valid, v_msg, v_details = verifier.verify_snapshot(parsed.snapshot_id)
        if not is_valid:
            envelope = build_envelope(
                operation="verify",
                operation_id="op-verify",
                state="FAILED",
                reason=ReasonCode.VERIFY_FAILED.value,
                snapshot_id=parsed.snapshot_id,
                details=v_details,
            )
            return 1, to_json(envelope)

        envelope = build_envelope(
            operation="verify",
            operation_id="op-verify",
            state="SUCCEEDED",
            reason=ReasonCode.SUCCESS.value,
            snapshot_id=parsed.snapshot_id,
            details=v_details,
        )
        return 0, to_json(envelope)

    elif command == "status":
        op_id = parsed.operation_id
        if not validate_operation_id(op_id):
            envelope = build_envelope(
                operation="status",
                operation_id="op-error",
                state="REJECTED",
                reason=ReasonCode.INVALID_INPUT.value,
                snapshot_id=None,
                details={"error": f"Invalid operation_id format: '{op_id}'"},
            )
            return 1, to_json(envelope)

        manager = OperationManager()
        status_info = manager.get_operation_status(op_id)
        if status_info is None:
            envelope = build_envelope(
                operation="status",
                operation_id=op_id,
                state="REJECTED",
                reason=ReasonCode.INVALID_INPUT.value,
                snapshot_id=None,
                details={"error": f"Operation '{op_id}' not found"},
            )
            return 1, to_json(envelope)

        envelope = build_envelope(
            operation="status",
            operation_id=op_id,
            state=status_info.get("state", "SUCCEEDED"),
            reason=status_info.get("reason", ReasonCode.SUCCESS.value),
            snapshot_id=status_info.get("details", {}).get("snapshot_id"),
            details=status_info.get("details", {}),
        )
        return 0, to_json(envelope)

    envelope = build_envelope(
        operation="unknown",
        operation_id="op-error",
        state="REJECTED",
        reason=ReasonCode.INVALID_INPUT.value,
        snapshot_id=None,
        details={"error": f"Unhandled command: {command}"},
    )
    return 1, to_json(envelope)


def main() -> None:
    code, output = run_cli(sys.argv[1:])
    print(output)
    sys.exit(code)


if __name__ == "__main__":
    main()
