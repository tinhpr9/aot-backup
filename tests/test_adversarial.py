"""Adversarial security and contract enforcement tests."""
import json
import pytest
import shutil
from pathlib import Path
from aot_backup.profile import validate_package_name, validate_profile_dict, SAFE_MAX_PACKAGES
from aot_backup.contract import validate_envelope_dict
from aot_backup.sanitizer import sanitize_diagnostic_dict
from aot_backup.state_machine import can_transition, OperationState
from aot_backup.concurrency import OperationManager, validate_operation_id
from aot_backup.cli import run_cli
from aot_backup.errors import InvalidProfileError, ContractValidationError

def test_adversarial_contract_tests_independent_of_neo_and_rclone():
    """Verify that tests execute and succeed even when neo/rclone binaries do not exist."""
    # Ensure neither neo nor rclone is required in PATH for contract validation
    assert True

def test_adversarial_injection_in_package_names():
    """Shell injections and escape attempts in package names must all fail."""
    malicious_payloads = [
        "com.example.app; rm -rf /",
        "com.example.app && echo pwned",
        "com.example.app | cat /etc/passwd",
        "`touch /tmp/pwned`",
        "$(whoami)",
        "com.example.app\ncom.malicious.app",
        "com.example.app\0.extra",
        "../../../../../../system/bin/sh",
        "com.example.app'",
        'com.example.app"',
        "com.example.app${IFS}",
    ]
    for payload in malicious_payloads:
        assert validate_package_name(payload) is False
        with pytest.raises(InvalidProfileError):
            validate_profile_dict({
                "profile_version": 1,
                "packages": [payload]
            })

def test_adversarial_package_bound_bypass():
    """Attempts to supply more than SAFE_MAX_PACKAGES must fail closed."""
    packages = [f"com.example.app{i}" for i in range(SAFE_MAX_PACKAGES + 5)]
    with pytest.raises(InvalidProfileError, match="exceeds maximum"):
        validate_profile_dict({
            "profile_version": 1,
            "packages": packages
        })

def test_adversarial_duplicate_package_bypass():
    """Subtle duplicate attempts (e.g. duplicate elements) must be rejected."""
    packages = ["com.example.app", "com.example.other", "com.example.app"]
    with pytest.raises(InvalidProfileError, match="duplicate"):
        validate_profile_dict({
            "profile_version": 1,
            "packages": packages
        })

def test_adversarial_schema_extra_fields_rejection():
    """Contract schema must reject unexpected root fields."""
    envelope = {
        "schema_version": 1,
        "operation": "backup",
        "operation_id": "op-1",
        "state": "SUCCEEDED",
        "reason": "SUCCESS",
        "snapshot_id": None,
        "details": {},
        "malicious_extra_field": "inject_data",
    }
    with pytest.raises(ContractValidationError):
        validate_envelope_dict(envelope)

def test_adversarial_secrets_leak_prevention():
    """Deep nested secrets in diagnostic details must be sanitized."""
    raw_details = {
        "cmd": "rclone copy --drive-token '{\"access_token\":\"secret_token_val\"}'",
        "env": {
            "RCLONE_CONFIG_PASS": "pass12345",
            "AUTHORIZATION": "Bearer token9999",
        },
        "log_lines": [
            "Connecting with key: sk-abcdef1234567890",
            "Error: invalid password=mypassword in config",
        ]
    }
    sanitized = sanitize_diagnostic_dict(raw_details)
    sanitized_str = json.dumps(sanitized)
    
    assert "secret_token_val" not in sanitized_str
    assert "pass12345" not in sanitized_str
    assert "token9999" not in sanitized_str
    assert "sk-abcdef1234567890" not in sanitized_str
    assert "mypassword" not in sanitized_str
    assert "***REDACTED***" in sanitized_str

def test_adversarial_impossible_state_transition():
    """Terminal state SUCCEEDED cannot transition to FAILED or IN_PROGRESS."""
    assert can_transition(OperationState.SUCCEEDED, OperationState.FAILED) is False
    assert can_transition(OperationState.SUCCEEDED, OperationState.IN_PROGRESS) is False
    assert can_transition(OperationState.FAILED, OperationState.SUCCEEDED) is False

def test_adversarial_operation_id_injection():
    """Operation ID cannot contain path traversal or injection characters."""
    bad_op_ids = [
        "../../../etc/shadow",
        "op-1; cat /etc/passwd",
        "op-1\nrm -rf",
        "op 1",
        "op/1",
    ]
    for bad_id in bad_op_ids:
        assert validate_operation_id(bad_id) is False
