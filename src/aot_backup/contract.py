"""Canonical contract envelopes, validation, and serialization."""
import json
import re
from dataclasses import asdict, dataclass
from typing import Any, Dict, Optional
from aot_backup.errors import ContractValidationError, ReasonCode
from aot_backup.sanitizer import sanitize_diagnostic_dict
from aot_backup.version import get_schema_version

_SNAPSHOT_ID_REGEX = re.compile(r"^[a-zA-Z0-9._-]{1,128}$")
_OP_ID_REGEX = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_ALLOWED_OPERATIONS = {"backup", "restore", "verify", "status", "version", "unknown"}
_ALLOWED_STATES = {"QUEUED", "IN_PROGRESS", "SUCCEEDED", "FAILED", "REJECTED"}
_ALLOWED_REASONS = {r.value for r in ReasonCode}

@dataclass(frozen=True)
class AotBackupEnvelope:
    schema_version: int
    operation: str
    operation_id: str
    state: str
    reason: str
    snapshot_id: Optional[str]
    details: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def validate_envelope_dict(data: Any) -> bool:
    """Validate that an envelope dictionary conforms strictly to the canonical contract."""
    if not isinstance(data, dict):
        raise ContractValidationError("Envelope must be a JSON object")

    required_keys = {
        "schema_version",
        "operation",
        "operation_id",
        "state",
        "reason",
        "snapshot_id",
        "details",
    }
    actual_keys = set(data.keys())

    if actual_keys != required_keys:
        missing = required_keys - actual_keys
        extra = actual_keys - required_keys
        if missing:
            raise ContractValidationError(f"Missing required envelope keys: {missing}")
        if extra:
            raise ContractValidationError(f"Unexpected extra envelope keys: {extra}")

    if data["schema_version"] != 1:
        raise ContractValidationError(f"Invalid schema_version: {data['schema_version']}, expected 1")

    if data["operation"] not in _ALLOWED_OPERATIONS:
        raise ContractValidationError(f"Invalid operation: '{data['operation']}'")

    if not isinstance(data["operation_id"], str) or not _OP_ID_REGEX.match(data["operation_id"]):
        raise ContractValidationError(f"Invalid operation_id format: '{data.get('operation_id')}'")

    if data["state"] not in _ALLOWED_STATES:
        raise ContractValidationError(f"Invalid state: '{data['state']}'")

    if data["reason"] not in _ALLOWED_REASONS:
        raise ContractValidationError(f"Invalid reason code: '{data['reason']}'")

    snapshot_id = data["snapshot_id"]
    if snapshot_id is not None:
        if not isinstance(snapshot_id, str) or not _SNAPSHOT_ID_REGEX.match(snapshot_id):
            raise ContractValidationError(f"Invalid snapshot_id format: '{snapshot_id}'")

    if not isinstance(data["details"], dict):
        raise ContractValidationError("Envelope 'details' must be an object")

    return True

# Alias for convenience
validate_envelope = validate_envelope_dict


def build_envelope(
    operation: str,
    operation_id: str,
    state: str,
    reason: str,
    snapshot_id: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Construct and sanitize a contract-compliant response envelope."""
    sanitized_details = sanitize_diagnostic_dict(details or {})
    envelope = {
        "schema_version": get_schema_version(),
        "operation": operation,
        "operation_id": operation_id,
        "state": state,
        "reason": reason,
        "snapshot_id": snapshot_id,
        "details": sanitized_details,
    }
    validate_envelope_dict(envelope)
    return envelope


def to_json(envelope: Dict[str, Any]) -> str:
    """Serialize envelope to deterministic JSON string."""
    return json.dumps(envelope, sort_keys=True, indent=2)
