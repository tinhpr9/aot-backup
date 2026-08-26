"""Concurrency controls, operation ID validation, and local journal management."""
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, Optional
from aot_backup.errors import ConcurrencyError, InvalidInputError, ReasonCode

_OP_ID_REGEX = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_ANDROID_JOURNAL_DIR = Path("/data/local/tmp/aot_backup_journal")
_LINUX_FALLBACK_JOURNAL_DIR = Path("/tmp/aot_backup_journal")


def _default_journal_dir() -> Path:
    """Choose a device-local journal that stays outside live Termux on Android/PRoot."""
    if os.environ.get("ANDROID_ROOT") or Path("/system/bin/pm").exists():
        return _ANDROID_JOURNAL_DIR
    return _LINUX_FALLBACK_JOURNAL_DIR


def validate_operation_id(op_id: Any) -> bool:
    """Check if operation_id is non-empty, string, and matches allowed regex pattern."""
    if not isinstance(op_id, str):
        return False
    return bool(_OP_ID_REGEX.match(op_id))


class OperationConflictError(ConcurrencyError):
    def __init__(self, message: str, reason: ReasonCode = ReasonCode.BUSY, details: Optional[Dict[str, Any]] = None):
        super().__init__(f"[{reason.value}] {message}", reason=reason, details=details)


class OperationManager:
    """Manages device-local single-flight locking and operation lifecycle records."""
    def __init__(self, journal_dir: Optional[Path] = None):
        self.journal_dir = _default_journal_dir() if journal_dir is None else Path(journal_dir)
        self.journal_dir.mkdir(parents=True, exist_ok=True)
        self.active_lock_file = self.journal_dir / "active_operation.lock"

    def start_operation(self, operation_id: str, operation_type: str) -> None:
        """Acquire lock for destructive operation or fail closed."""
        if not validate_operation_id(operation_id):
            raise InvalidInputError(f"Invalid operation_id: '{operation_id}'")

        if self.active_lock_file.exists():
            try:
                active_info = json.loads(self.active_lock_file.read_text(encoding="utf-8"))
                active_id = active_info.get("operation_id")
                if active_id == operation_id:
                    raise OperationConflictError(
                        f"Operation '{operation_id}' is already running",
                        reason=ReasonCode.ALREADY_RUNNING,
                        details={"operation_id": operation_id, "type": operation_type}
                    )
                else:
                    raise OperationConflictError(
                        f"Device is busy executing operation '{active_id}'",
                        reason=ReasonCode.BUSY,
                        details={"active_operation_id": active_id, "requested_operation_id": operation_id}
                    )
            except (json.JSONDecodeError, OSError):
                raise OperationConflictError("Device operation lock is active and cannot be acquired", reason=ReasonCode.BUSY)

        lock_data = {
            "operation_id": operation_id,
            "type": operation_type,
            "state": "IN_PROGRESS"
        }
        self.active_lock_file.write_text(json.dumps(lock_data), encoding="utf-8")

    def finish_operation(
        self,
        operation_id: str,
        state: str,
        reason: str,
        details: Optional[Dict[str, Any]] = None
    ) -> None:
        """Release lock and persist operation status to journal."""
        if not validate_operation_id(operation_id):
            raise InvalidInputError(f"Invalid operation_id: '{operation_id}'")

        record = {
            "operation_id": operation_id,
            "state": state,
            "reason": reason,
            "details": details or {}
        }
        op_file = self.journal_dir / f"{operation_id}.json"
        op_file.write_text(json.dumps(record, sort_keys=True), encoding="utf-8")

        if self.active_lock_file.exists():
            try:
                self.active_lock_file.unlink()
            except OSError:
                pass

    def get_operation_status(self, operation_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve historical or active status for a given operation_id."""
        if not validate_operation_id(operation_id):
            return None

        op_file = self.journal_dir / f"{operation_id}.json"
        if op_file.exists():
            try:
                return json.loads(op_file.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                return None

        if self.active_lock_file.exists():
            try:
                active_info = json.loads(self.active_lock_file.read_text(encoding="utf-8"))
                if active_info.get("operation_id") == operation_id:
                    return active_info
            except (json.JSONDecodeError, OSError):
                return None

        return None
