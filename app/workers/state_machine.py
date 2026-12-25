"""Explicit validated state machine for durable background jobs (Week 7 Step 7F)."""

from __future__ import annotations

from app.core.enums import BackgroundJobStatus

ALLOWED_JOB_TRANSITIONS: dict[BackgroundJobStatus, frozenset[BackgroundJobStatus]] = {
    BackgroundJobStatus.PENDING: frozenset(
        {
            BackgroundJobStatus.RUNNING,
            BackgroundJobStatus.CANCELLED,
        }
    ),
    BackgroundJobStatus.RUNNING: frozenset(
        {
            BackgroundJobStatus.COMPLETED,
            BackgroundJobStatus.RETRY_WAIT,
            BackgroundJobStatus.DEAD_LETTERED,
            BackgroundJobStatus.PENDING,  # expired-lease reclamation only
            BackgroundJobStatus.CANCELLED,
        }
    ),
    BackgroundJobStatus.RETRY_WAIT: frozenset(
        {
            BackgroundJobStatus.RUNNING,
            BackgroundJobStatus.CANCELLED,
        }
    ),
    BackgroundJobStatus.COMPLETED: frozenset(),
    BackgroundJobStatus.DEAD_LETTERED: frozenset(),
    BackgroundJobStatus.CANCELLED: frozenset(),
}

TERMINAL_JOB_STATUSES: frozenset[BackgroundJobStatus] = frozenset(
    {
        BackgroundJobStatus.COMPLETED,
        BackgroundJobStatus.DEAD_LETTERED,
        BackgroundJobStatus.CANCELLED,
    }
)


class InvalidJobTransitionError(ValueError):
    """Raised when attempting an illegal background job state transition."""


def validate_job_transition(
    current: BackgroundJobStatus | str,
    target: BackgroundJobStatus | str,
) -> None:
    """Validate ``current -> target`` strictly against ALLOWED_JOB_TRANSITIONS."""
    current_enum = (
        current if isinstance(current, BackgroundJobStatus) else BackgroundJobStatus(current)
    )
    target_enum = target if isinstance(target, BackgroundJobStatus) else BackgroundJobStatus(target)
    allowed = ALLOWED_JOB_TRANSITIONS.get(current_enum, frozenset())
    if target_enum not in allowed:
        raise InvalidJobTransitionError(
            f"Illegal background job transition: {current_enum.value} -> {target_enum.value}"
        )
