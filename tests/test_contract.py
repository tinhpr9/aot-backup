"""Tests for contract envelopes, schema validation, and reason codes."""
import json
import pytest
from aot_backup.contract import (
    build_envelope,
    validate_envelope,
    validate_envelope_dict,
    AotBackupEnvelope,
)
from aot_backup.errors import (
    ReasonCode,
    ContractValidationError,
)

def test_build_and_validate_valid_envelope():
    """Valid envelope satisfies contract schema."""
    envelope = build_envelope(
        operation="backup",
        operation_id="op-101",
        state="SUCCEEDED",
        reason="SUCCESS",
        snapshot_id="snap-2026-08-24-001",
        details={"app_count": 29}
    )
    assert validate_envelope_dict(envelope) is True
    assert envelope["schema_version"] == 1
    assert envelope["operation"] == "backup"
    assert envelope["state"] == "SUCCEEDED"
    assert envelope["reason"] == "SUCCESS"

def test_invalid_operation_rejected():
    """Unsupported operations fail schema validation."""
    envelope = {
        "schema_version": 1,
        "operation": "unsupported_op",
        "operation_id": "op-1",
        "state": "SUCCEEDED",
        "reason": "SUCCESS",
        "snapshot_id": None,
        "details": {}
    }
    with pytest.raises(ContractValidationError):
        validate_envelope_dict(envelope)

def test_incompatible_schema_version_rejected():
    """Schema version other than 1 must be rejected."""
    envelope = {
        "schema_version": 2,
        "operation": "backup",
        "operation_id": "op-1",
        "state": "SUCCEEDED",
        "reason": "SUCCESS",
        "snapshot_id": None,
        "details": {}
    }
    with pytest.raises(ContractValidationError, match="schema_version"):
        validate_envelope_dict(envelope)

def test_unknown_reason_code_rejected():
    """Public reason code must strictly belong to bounded ReasonCode enum."""
    envelope = {
        "schema_version": 1,
        "operation": "backup",
        "operation_id": "op-1",
        "state": "FAILED",
        "reason": "SOME_ARBITRARY_ERROR_STRING",
        "snapshot_id": None,
        "details": {}
    }
    with pytest.raises(ContractValidationError, match="reason"):
        validate_envelope_dict(envelope)

def test_missing_required_fields_rejected():
    """Envelopes missing required fields fail closed."""
    incomplete = {
        "schema_version": 1,
        "operation": "backup",
        # missing operation_id, state, reason, etc.
    }
    with pytest.raises(ContractValidationError):
        validate_envelope_dict(incomplete)

def test_all_reason_codes_are_defined_and_valid():
    """All enumerated reason codes must be valid strings in ReasonCode."""
    for reason in ReasonCode:
        env = build_envelope(
            operation="status",
            operation_id="op-test",
            state="SUCCEEDED" if reason == ReasonCode.SUCCESS else "FAILED",
            reason=reason.value,
            snapshot_id=None,
            details={}
        )
        assert validate_envelope_dict(env) is True
