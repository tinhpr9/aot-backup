"""Tests for state machine transitions and invalid transition rejection."""
import pytest
from aot_backup.state_machine import (
    OperationState,
    validate_transition,
    can_transition,
    InvalidStateTransitionError,
)

def test_valid_state_transitions():
    """Valid transitions in the lifecycle must succeed."""
    assert can_transition(OperationState.QUEUED, OperationState.IN_PROGRESS) is True
    assert can_transition(OperationState.QUEUED, OperationState.REJECTED) is True
    assert can_transition(OperationState.QUEUED, OperationState.FAILED) is True
    assert can_transition(OperationState.IN_PROGRESS, OperationState.SUCCEEDED) is True
    assert can_transition(OperationState.IN_PROGRESS, OperationState.FAILED) is True

def test_invalid_state_transitions_raise_error():
    """Terminal states or invalid leaps must fail closed."""
    invalid_pairs = [
        (OperationState.SUCCEEDED, OperationState.IN_PROGRESS),
        (OperationState.SUCCEEDED, OperationState.QUEUED),
        (OperationState.FAILED, OperationState.SUCCEEDED),
        (OperationState.FAILED, OperationState.IN_PROGRESS),
        (OperationState.REJECTED, OperationState.SUCCEEDED),
        (OperationState.QUEUED, OperationState.SUCCEEDED),  # cannot jump from queued straight to succeeded without running
    ]
    for current, target in invalid_pairs:
        assert can_transition(current, target) is False
        with pytest.raises(InvalidStateTransitionError, match="Cannot transition"):
            validate_transition(current, target)
