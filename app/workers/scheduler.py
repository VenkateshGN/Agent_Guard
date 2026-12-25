"""Durable PostgreSQL scheduler that enqueues idempotent AgentGuard background jobs."""

from __future__ import annotations

import time
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.enums import (
    BackgroundJobType,
    ExecutionState,
    RecoveryAction,
    RecoveryDecisionStatus,
)
from app.core.logging import get_logger
from app.db.base import utc_now
from app.db.models.action_request import ActionRequest
from app.db.models.execution import Execution
from app.db.models.recovery_decision import RecoveryDecision
from app.modules.execution.adapters.registry import AdapterRegistry
from app.modules.recovery.snapshots import parse_iso_utc
from app.workers.job_claim import BackgroundJobRepository

logger = get_logger(__name__)

_ACTIVE_WAIT_STATUSES = (
    RecoveryDecisionStatus.PENDING.value,
    RecoveryDecisionStatus.APPROVED.value,
)
_WAIT_SCHEDULE_KEYS = ("next_attempt_at", "wait_until", "earliest_retry_at")


def extract_wait_schedule_at(details: object) -> datetime | None:
    """Extract an optional immutable schedule timestamp from RecoveryDecision.details."""
    if not isinstance(details, dict):
        return None
    for key in _WAIT_SCHEDULE_KEYS:
        parsed = parse_iso_utc(details.get(key))
        if parsed is not None:
            return parsed.astimezone(UTC)
    return None


class DurableScheduler:
    """Periodically enqueues bounded, deduplicated background jobs in PostgreSQL."""

    def __init__(
        self,
        *,
        settings: Settings,
        job_repo: BackgroundJobRepository,
        adapter_registry: AdapterRegistry,
    ) -> None:
        self._settings = settings
        self._job_repo = job_repo
        self._registry = adapter_registry
        self._last_run: dict[str, float] = {}

    def _is_due(self, name: str, interval_seconds: float, now_mono: float) -> bool:
        prev = self._last_run.get(name)
        if prev is None or (now_mono - prev) >= interval_seconds:
            self._last_run[name] = now_mono
            return True
        return False

    def schedule_due_jobs(self, session: Session) -> dict[str, int]:
        """Run any due scan/enqueue passes and commit once; returns inserted job counts."""
        now_mono = time.monotonic()
        enqueued: dict[str, int] = {}
        max_attempts = self._settings.worker_max_job_attempts

        for name, interval, job_type, dedup_key in (
            (
                "maintenance",
                self._settings.worker_maintenance_interval_seconds,
                BackgroundJobType.WORKER_MAINTENANCE,
                "scan:worker_maintenance",
            ),
            (
                "stale_scan",
                self._settings.worker_stale_scan_interval_seconds,
                BackgroundJobType.STALE_EXECUTION_SCAN,
                "scan:stale_execution",
            ),
            (
                "approval_expire",
                self._settings.worker_approval_expire_interval_seconds,
                BackgroundJobType.APPROVAL_EXPIRATION,
                "scan:approval_expiration",
            ),
        ):
            if self._is_due(name, interval, now_mono) and (
                self._job_repo.enqueue_idempotent(
                    session,
                    job_type=job_type,
                    dedup_key=dedup_key,
                    max_attempts=max_attempts,
                )
                is not None
            ):
                enqueued[job_type.value] = 1

        if self._is_due(
            "unknown_reconcile",
            self._settings.worker_unknown_reconcile_interval_seconds,
            now_mono,
        ):
            count = self.enqueue_unknown_reconciliations(session)
            if count:
                enqueued[BackgroundJobType.UNKNOWN_EXECUTION_RECONCILIATION.value] = count

        if self._is_due(
            "wait_recovery",
            self._settings.worker_wait_recovery_interval_seconds,
            now_mono,
        ):
            count = self.enqueue_wait_recoveries(session)
            if count:
                enqueued[BackgroundJobType.WAIT_RECOVERY.value] = count

        session.commit()
        return enqueued

    def enqueue_unknown_reconciliations(self, session: Session) -> int:
        """Schedule bounded UNKNOWN reconciliation jobs for lookup-capable adapters only."""
        stmt = (
            select(Execution.id, Execution.action_id, ActionRequest.action_type)
            .join(ActionRequest, ActionRequest.id == Execution.action_id)
            .where(Execution.status == ExecutionState.UNKNOWN.value)
            .order_by(Execution.updated_at.asc(), Execution.id.asc())
            .limit(self._settings.worker_batch_size)
        )
        rows = session.execute(stmt).all()
        inserted = 0
        for exec_id, action_id, action_type in rows:
            adapter = self._registry.get(str(action_type))
            if adapter is None or not adapter.capabilities.supports_outcome_lookup:
                continue
            created = self._job_repo.enqueue_idempotent(
                session,
                job_type=BackgroundJobType.UNKNOWN_EXECUTION_RECONCILIATION,
                dedup_key=f"recon:{exec_id}",
                execution_id=exec_id,
                action_request_id=action_id,
                max_attempts=self._settings.worker_max_job_attempts,
            )
            if created is not None:
                inserted += 1
        return inserted

    def enqueue_wait_recoveries(self, session: Session) -> int:
        """Schedule bounded WAIT_RECOVERY jobs honoring immutable details schedule timestamps."""
        stmt = (
            select(
                RecoveryDecision.id,
                RecoveryDecision.execution_id,
                RecoveryDecision.details,
                Execution.action_id,
                Execution.status,
            )
            .join(Execution, Execution.id == RecoveryDecision.execution_id)
            .where(
                RecoveryDecision.recovery_action == RecoveryAction.WAIT.value,
                RecoveryDecision.status.in_(_ACTIVE_WAIT_STATUSES),
            )
            .order_by(RecoveryDecision.created_at.asc(), RecoveryDecision.id.asc())
            .limit(self._settings.worker_batch_size)
        )
        rows = session.execute(stmt).all()
        now = utc_now()
        inserted = 0
        for decision_id, exec_id, details, action_id, exec_status in rows:
            if exec_status in (
                ExecutionState.SUCCEEDED.value,
                ExecutionState.FAILED.value,
                ExecutionState.ESCALATED.value,
            ):
                continue
            scheduled_at = extract_wait_schedule_at(details)
            # Keep future timestamps untouched so WAIT jobs never fire ahead of schedule.
            effective_schedule = scheduled_at if (scheduled_at and scheduled_at > now) else None
            created = self._job_repo.enqueue_idempotent(
                session,
                job_type=BackgroundJobType.WAIT_RECOVERY,
                dedup_key=f"wait:{decision_id}",
                execution_id=exec_id,
                action_request_id=action_id,
                recovery_decision_id=decision_id,
                scheduled_at=effective_schedule,
                max_attempts=self._settings.worker_max_job_attempts,
            )
            if created is not None:
                inserted += 1
        return inserted
