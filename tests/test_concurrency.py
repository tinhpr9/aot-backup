"""Tests for operation_id validation and concurrency management."""
import pytest
from aot_backup.concurrency import (
    validate_operation_id,
    OperationManager,
    OperationConflictError,
)
from aot_backup.errors import InvalidInputError

def test_operation_id_syntax_validation():
    """Valid and invalid operation_id tokens."""
    valid_ids = [
        "op-12345",
        "action_backup_01",
        "abcDEF123",
        "0123456789-abcdef_ABCDEF",
    ]
    for op_id in valid_ids:
        assert validate_operation_id(op_id) is True

    invalid_ids = [
        "",
        " ",
        "op/123",
        "op 123",
        "op$123",
        "op;rm",
        "a" * 65,  # exceeds max 64 chars
        None,
        12345,
    ]
    for op_id in invalid_ids:
        assert validate_operation_id(op_id) is False

def test_operation_manager_single_flight_and_idempotency(tmp_path):
    """Operation manager enforces single active destructive flight and records completed status."""
    manager = OperationManager(journal_dir=tmp_path)
    
    # Start operation 1
    manager.start_operation("op-1", "backup")
    
    # Concurrent destructive operation with different op_id must raise Conflict/Busy
    with pytest.raises(OperationConflictError, match="BUSY"):
        manager.start_operation("op-2", "restore")
        
    # Same operation_id while running must raise ALREADY_RUNNING
    with pytest.raises(OperationConflictError, match="ALREADY_RUNNING"):
        manager.start_operation("op-1", "backup")
        
    # Complete operation 1
    manager.finish_operation("op-1", state="SUCCEEDED", reason="SUCCESS", details={"snapshot_id": "snap-100"})
    
    # Query status of completed operation
    record = manager.get_operation_status("op-1")
    assert record is not None
    assert record["state"] == "SUCCEEDED"
    assert record["reason"] == "SUCCESS"
    assert record["details"]["snapshot_id"] == "snap-100"
    
    # Once finished, another operation can run
    manager.start_operation("op-2", "restore")
    manager.finish_operation("op-2", state="FAILED", reason="RESTORE_FAILED", details={"error": "simulated"})
    
    rec2 = manager.get_operation_status("op-2")
    assert rec2["state"] == "FAILED"

def test_operation_manager_invalid_inputs(tmp_path):
    """Operation manager rejects invalid operation IDs."""
    manager = OperationManager(journal_dir=tmp_path)
    with pytest.raises(InvalidInputError):
        manager.start_operation("bad id!", "backup")
    with pytest.raises(InvalidInputError):
        manager.finish_operation("bad id!", "SUCCEEDED", "SUCCESS")
    assert manager.get_operation_status("bad id!") is None

def test_operation_manager_corrupted_lock_fails_closed(tmp_path):
    """Corrupted lock file causes operation to fail closed."""
    manager = OperationManager(journal_dir=tmp_path)
    (tmp_path / "active_operation.lock").write_text("corrupted json", encoding="utf-8")
    with pytest.raises(OperationConflictError, match="BUSY"):
        manager.start_operation("op-new", "backup")
