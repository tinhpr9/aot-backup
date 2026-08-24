"""Reason codes and typed error hierarchy for aot-backup."""
from enum import Enum
from typing import Any, Dict, Optional

class ReasonCode(str, Enum):
    """Stable, bounded reason codes exposed in the public envelope contract."""
    SUCCESS = "SUCCESS"
    INVALID_INPUT = "INVALID_INPUT"
    INVALID_PROFILE = "INVALID_PROFILE"
    PROVIDER_UNAVAILABLE = "PROVIDER_UNAVAILABLE"
    ROOT_UNAVAILABLE = "ROOT_UNAVAILABLE"
    BACKUP_FAILED = "BACKUP_FAILED"
    INTEGRITY_FAILED = "INTEGRITY_FAILED"
    CLOUD_FAILED = "CLOUD_FAILED"
    RESTORE_FAILED = "RESTORE_FAILED"
    VERIFY_FAILED = "VERIFY_FAILED"
    BUSY = "BUSY"
    ALREADY_RUNNING = "ALREADY_RUNNING"
    TIMEOUT = "TIMEOUT"
    INTERNAL_ERROR = "INTERNAL_ERROR"


class AotBackupError(Exception):
    """Base application exception with structured reason and diagnostic details."""
    def __init__(
        self,
        message: str,
        reason: ReasonCode = ReasonCode.INTERNAL_ERROR,
        state: str = "FAILED",
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message)
        self.reason = reason
        self.state = state
        self.details = details or {}


class InvalidInputError(AotBackupError):
    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(message, reason=ReasonCode.INVALID_INPUT, state="REJECTED", details=details)


class InvalidProfileError(AotBackupError):
    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(message, reason=ReasonCode.INVALID_PROFILE, state="REJECTED", details=details)


class ContractValidationError(AotBackupError):
    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(message, reason=ReasonCode.INVALID_INPUT, state="REJECTED", details=details)


class ConcurrencyError(AotBackupError):
    def __init__(self, message: str, reason: ReasonCode = ReasonCode.BUSY, details: Optional[Dict[str, Any]] = None):
        super().__init__(message, reason=reason, state="REJECTED", details=details)
