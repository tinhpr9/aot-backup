"""Operation state machine defining valid lifecycle states and transitions."""
from enum import Enum
from typing import Dict, Set
from aot_backup.errors import AotBackupError, ReasonCode

class OperationState(str, Enum):
    QUEUED = "QUEUED"
    IN_PROGRESS = "IN_PROGRESS"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    REJECTED = "REJECTED"


class InvalidStateTransitionError(AotBackupError):
    def __init__(self, current: str, target: str):
        super().__init__(
            f"Cannot transition operation from {current} to {target}",
            reason=ReasonCode.INTERNAL_ERROR,
            state="FAILED",
            details={"current_state": current, "target_state": target}
        )


_VALID_TRANSITIONS: Dict[OperationState, Set[OperationState]] = {
    OperationState.QUEUED: {
        OperationState.IN_PROGRESS,
        OperationState.REJECTED,
        OperationState.FAILED,
    },
    OperationState.IN_PROGRESS: {
        OperationState.SUCCEEDED,
        OperationState.FAILED,
    },
    OperationState.SUCCEEDED: set(),  # Terminal
    OperationState.FAILED: set(),     # Terminal
    OperationState.REJECTED: set(),   # Terminal
}

def can_transition(current: OperationState, target: OperationState) -> bool:
    """Check whether a transition between two states is valid."""
    allowed = _VALID_TRANSITIONS.get(current, set())
    return target in allowed

def validate_transition(current: OperationState, target: OperationState) -> None:
    """Raise InvalidStateTransitionError if transition is not permitted."""
    if not can_transition(current, target):
        raise InvalidStateTransitionError(current.value, target.value)
