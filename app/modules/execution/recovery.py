"""Stale STARTED execution-attempt detector for crash recovery (Step 4C).

Both Case A (crash before adapter invocation) and Case B (provider committed, crash before
Phase 3 commit) leave Execution.EXECUTING and ExecutionAttempt.STARTED. This detector never
assumes non-execution and never calls ``adapter.execute()``: it safely transitions stuck
attempts to ``UNKNOWN`` so Reconciliation can inspect provider state.
"""

from __future__ import annotations

from datetime import timedelta
from uuid import UUID

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.enums import (
    ActionState,
    AuditActorType,
    ExecutionAttemptStatus,
    ExecutionState,
)
from app.core.exceptions import RequestValidationError
from app.core.logging import get_logger
from app.db.base import utc_now
from app.modules.audit.repository import AuditRepository
from app.modules.execution.repository import ExecutionRepository
from app.modules.execution.schemas import StaleSweepResponse

logger = get_logger(__name__)

DEFAULT_STALE_SWEEP_LIMIT = 100
MAX_STALE_SWEEP_LIMIT = 500
_RECOVERY_ACTOR_ID = "stale-attempt-detector"


class StaleAttemptDetector:
    """Safely marks stale STARTED attempts UNKNOWN without calling adapters."""

    def __init__(
        self,
        *,
        execution_repo: ExecutionRepository | None = None,
        audit_repo: AuditRepository | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._repo = execution_repo or ExecutionRepository()
        self._audit_repo = audit_repo or AuditRepository()
        self._settings = settings

    def _get_settings(self) -> Settings:
        return self._settings if self._settings is not None else get_settings()

    def sweep_stale(
        self,
        session: Session,
        *,
        limit: int = DEFAULT_STALE_SWEEP_LIMIT,
    ) -> StaleSweepResponse:
        """Transition up to ``limit`` stale STARTED attempts to UNKNOWN independently."""
        if isinstance(limit, bool) or not (1 <= limit <= MAX_STALE_SWEEP_LIMIT):
            raise RequestValidationError(
                f"limit must be between 1 and {MAX_STALE_SWEEP_LIMIT}.",
                code="VALIDATION_ERROR",
            )

        settings = self._get_settings()
        now = utc_now()
        grace = settings.stale_attempt_grace_seconds
        default_cutoff = now - timedelta(seconds=float(settings.execution_timeout_seconds) + grace)
        adapter_cutoffs = {
            adapter_name: now - timedelta(seconds=float(timeout_sec) + grace)
            for adapter_name, timeout_sec in sorted(
                settings.execution_adapter_timeout_overrides.items()
            )
        }
        candidates = self._repo.list_stale_started_attempts(
            session,
            cutoff=default_cutoff,
            adapter_cutoffs=adapter_cutoffs,
            limit=limit,
        )
        marked_execution_ids: list[UUID] = []

        for action_id, execution_id, attempt_id in candidates:
            try:
                action = self._repo.lock_action_by_id_for_update(session, action_id=action_id)
                if action is None:
                    session.rollback()
                    continue
                execution = self._repo.lock_execution_for_update(
                    session,
                    execution_id=execution_id,
                    action_id=action.id,
                )
                if execution is None:
                    session.rollback()
                    continue
                attempt = self._repo.lock_attempt_for_update(
                    session,
                    attempt_id=attempt_id,
                    execution_id=execution.id,
                )
                if attempt is None:
                    session.rollback()
                    continue

                item_now = utc_now()
                adapter_name = (
                    attempt.request_metadata.get("adapter")
                    if isinstance(attempt.request_metadata, dict)
                    else None
                )
                timeout_seconds = (
                    settings.resolve_execution_timeout(adapter_name)
                    if isinstance(adapter_name, str) and adapter_name
                    else float(settings.execution_timeout_seconds)
                )
                stale_window = timedelta(
                    seconds=timeout_seconds + settings.stale_attempt_grace_seconds
                )
                if (
                    attempt.status != ExecutionAttemptStatus.STARTED.value
                    or attempt.started_at >= item_now - stale_window
                ):
                    session.rollback()
                    continue

                done_at = max(item_now, attempt.started_at)
                attempt.status = ExecutionAttemptStatus.UNKNOWN.value
                attempt.completed_at = done_at
                attempt.error_type = "StaleAttemptTimeout"
                attempt.error_message = (
                    "Execution attempt exceeded stale deadline; outcome UNKNOWN."
                )

                previous_exec_status = execution.status
                execution.status = ExecutionState.UNKNOWN.value
                execution.completed_at = None
                # Parent ActionRequest remains EXECUTING while outcome is unresolved.
                action.status = ActionState.EXECUTING.value

                self._repo.save_finalization(
                    session,
                    execution=execution,
                    attempt=attempt,
                    action=action,
                )
                self._audit_repo.append(
                    session,
                    event_type="execution.outcome_unknown",
                    actor_type=AuditActorType.SYSTEM,
                    actor_id=_RECOVERY_ACTOR_ID,
                    action_id=action.id,
                    execution_id=execution.id,
                    agent_id=action.agent_id,
                    description="Stale STARTED attempt marked UNKNOWN pending reconciliation.",
                    event_data={
                        "execution_id": str(execution.id),
                        "attempt_id": str(attempt.id),
                        "attempt_number": attempt.attempt_number,
                        "previous_execution_status": previous_exec_status,
                        "new_execution_status": ExecutionState.UNKNOWN.value,
                        "attempt_status": ExecutionAttemptStatus.UNKNOWN.value,
                        "trigger": "stale_attempt_detected",
                    },
                    correlation_id=action.correlation_id,
                )
                session.commit()
                marked_execution_ids.append(execution.id)
            except SQLAlchemyError as exc:
                session.rollback()
                logger.error(
                    "Database error marking stale attempt UNKNOWN: %s",
                    exc.__class__.__name__,
                    extra={"execution_id": str(execution_id), "attempt_id": str(attempt_id)},
                )
                continue

        return StaleSweepResponse(
            marked_unknown_count=len(marked_execution_ids),
            execution_ids=marked_execution_ids,
        )
