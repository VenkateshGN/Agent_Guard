"""Explicit allowlist job handlers reusing existing AgentGuard domain services.

CRITICAL:
- Never executes arbitrary code or serialized instructions.
- Never calls ``adapter.execute()`` or generates new outbound idempotency keys.
- Never converts ``WAIT`` decisions into ``RETRY`` without the existing Recovery Engine.
- Re-reads referenced PostgreSQL records and revalidates eligibility before every operation.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.enums import (
    AuditActorType,
    BackgroundJobType,
    ExecutionState,
    RecoveryAction,
    RecoveryDecisionStatus,
)
from app.core.exceptions import ConflictError, InternalServerError, ResourceNotFoundError
from app.db.base import utc_now
from app.db.models.action_request import ActionRequest
from app.db.models.execution import Execution
from app.db.models.recovery_decision import RecoveryDecision
from app.modules.approvals.service import ApprovalService
from app.modules.audit.repository import AuditRepository
from app.modules.execution.adapters.registry import AdapterRegistry
from app.modules.execution.reconciliation import ReconciliationService
from app.modules.execution.recovery import StaleAttemptDetector
from app.workers.backoff import CancelJobSignal, PermanentJobError, TransientJobError
from app.workers.health import WorkerMetrics
from app.workers.job_claim import BackgroundJobRepository
from app.workers.lease import ClaimedJob
from app.workers.scheduler import extract_wait_schedule_at

_WORKER_ACTOR_ID = "background-worker"


@dataclass(frozen=True, slots=True)
class HandlerResult:
    """Outcome summary returned by an internal worker job handler."""

    status: str = "completed"
    retry_after_seconds: float | None = None
    reconciliation_outcome: str | None = None


class JobHandler(Protocol):
    def __call__(self, session: Session, job: ClaimedJob) -> HandlerResult: ...


def _record_audit(
    session: Session,
    audit_repo: AuditRepository,
    *,
    event_type: str,
    description: str,
    correlation_id: str,
    action_id=None,
    execution_id=None,
    event_data: dict[str, object] | None = None,
) -> None:
    audit_repo.append(
        session,
        event_type=event_type,
        actor_type=AuditActorType.SYSTEM,
        actor_id=_WORKER_ACTOR_ID,
        description=description,
        correlation_id=correlation_id,
        action_id=action_id,
        execution_id=execution_id,
        event_data=event_data or {},
    )


class WorkerJobHandlers:
    """Registry of explicit internal handlers backed by existing AgentGuard services."""

    def __init__(
        self,
        *,
        settings: Settings,
        job_repo: BackgroundJobRepository,
        audit_repo: AuditRepository,
        adapter_registry: AdapterRegistry,
        stale_detector: StaleAttemptDetector,
        reconciliation_service: ReconciliationService,
        approval_service: ApprovalService,
        metrics: WorkerMetrics,
    ) -> None:
        self._settings = settings
        self._job_repo = job_repo
        self._audit_repo = audit_repo
        self._registry = adapter_registry
        self._stale_detector = stale_detector
        self._reconciliation = reconciliation_service
        self._approvals = approval_service
        self._metrics = metrics
        self._dispatch: dict[BackgroundJobType, Callable[[Session, ClaimedJob], HandlerResult]] = {
            BackgroundJobType.STALE_EXECUTION_SCAN: self._handle_stale_execution_scan,
            BackgroundJobType.UNKNOWN_EXECUTION_RECONCILIATION: (
                self._handle_unknown_reconciliation
            ),
            BackgroundJobType.APPROVAL_EXPIRATION: self._handle_approval_expiration,
            BackgroundJobType.WAIT_RECOVERY: self._handle_wait_recovery,
            BackgroundJobType.WORKER_MAINTENANCE: self._handle_worker_maintenance,
        }

    def get_handler(
        self, job_type: BackgroundJobType
    ) -> Callable[[Session, ClaimedJob], HandlerResult]:
        handler = self._dispatch.get(job_type)
        if handler is None:
            raise PermanentJobError(
                "UNSUPPORTED_JOB_TYPE",
                f"Job type {job_type.value!r} is not in the worker allowlist.",
            )
        return handler

    def _handle_stale_execution_scan(self, session: Session, _job: ClaimedJob) -> HandlerResult:
        sweep = self._stale_detector.sweep_stale(session, limit=self._settings.worker_batch_size)
        return HandlerResult(status=f"marked_unknown:{sweep.marked_unknown_count}")

    def _handle_approval_expiration(self, session: Session, _job: ClaimedJob) -> HandlerResult:
        sweep = self._approvals.expire_overdue(session, limit=self._settings.worker_batch_size)
        return HandlerResult(status=f"expired:{sweep.expired_count}")

    def _handle_unknown_reconciliation(self, session: Session, job: ClaimedJob) -> HandlerResult:
        if job.execution_id is None:
            raise PermanentJobError(
                "MISSING_EXECUTION_ID",
                "UNKNOWN_EXECUTION_RECONCILIATION job requires execution_id.",
            )
        execution = session.get(Execution, job.execution_id)
        if execution is None:
            raise CancelJobSignal("EXECUTION_NOT_FOUND", "Referenced execution no longer exists.")

        if execution.status not in (
            ExecutionState.UNKNOWN.value,
            ExecutionState.RECONCILING.value,
        ):
            raise CancelJobSignal(
                "EXECUTION_NOT_UNKNOWN",
                f"Execution is already in state {execution.status}; skipping reconciliation.",
            )

        action = session.get(ActionRequest, execution.action_id)
        if action is None:
            raise CancelJobSignal("ACTION_NOT_FOUND", "Referenced action request no longer exists.")

        adapter = self._registry.get(action.action_type)
        if adapter is None or not adapter.capabilities.supports_outcome_lookup:
            raise CancelJobSignal(
                "LOOKUP_UNSUPPORTED",
                "Registered adapter does not support safe outcome lookup.",
            )

        try:
            resp = self._reconciliation.reconcile_execution(session, execution_id=execution.id)
        except ConflictError as exc:
            session.rollback()
            raise CancelJobSignal(
                exc.code or "RECONCILIATION_CONFLICT",
                "Execution is currently locked, backed off, or ineligible for reconciliation.",
            ) from exc
        except ResourceNotFoundError as exc:
            session.rollback()
            raise CancelJobSignal(
                "EXECUTION_NOT_FOUND",
                "Execution disappeared before reconciliation.",
            ) from exc
        except InternalServerError as exc:
            session.rollback()
            raise TransientJobError(
                "RECONCILIATION_TRANSIENT_ERROR",
                "Transient error during execution reconciliation.",
            ) from exc

        outcome_value = resp.outcome.value
        self._metrics.record_reconciliation_outcome(outcome_value)
        return HandlerResult(
            status=f"reconciled:{outcome_value}",
            reconciliation_outcome=outcome_value,
        )

    def _handle_wait_recovery(self, session: Session, job: ClaimedJob) -> HandlerResult:
        if job.recovery_decision_id is None:
            raise PermanentJobError(
                "MISSING_RECOVERY_DECISION_ID",
                "WAIT_RECOVERY job requires recovery_decision_id.",
            )
        decision = session.get(RecoveryDecision, job.recovery_decision_id)
        if decision is None:
            raise CancelJobSignal(
                "DECISION_NOT_FOUND",
                "Referenced WAIT recovery decision no longer exists.",
            )
        if decision.recovery_action != RecoveryAction.WAIT.value:
            raise CancelJobSignal(
                "DECISION_NOT_WAIT",
                "Referenced recovery decision is not a WAIT decision.",
            )
        if decision.status not in (
            RecoveryDecisionStatus.PENDING.value,
            RecoveryDecisionStatus.APPROVED.value,
        ):
            raise CancelJobSignal(
                "DECISION_NOT_ACTIVE",
                f"WAIT recovery decision is already {decision.status}.",
            )

        execution = session.get(Execution, decision.execution_id)
        if execution is None:
            raise CancelJobSignal("EXECUTION_NOT_FOUND", "Referenced execution no longer exists.")

        action = session.get(ActionRequest, execution.action_id)
        if action is None:
            raise CancelJobSignal("ACTION_NOT_FOUND", "Referenced action request no longer exists.")

        if execution.status in (
            ExecutionState.SUCCEEDED.value,
            ExecutionState.FAILED.value,
            ExecutionState.ESCALATED.value,
        ):
            raise CancelJobSignal(
                "EXECUTION_RESOLVED",
                f"Execution is already {execution.status}; cancelling WAIT job.",
            )

        # Honor immutable future schedule timestamps if woken early (e.g. clock skew).
        scheduled_at = extract_wait_schedule_at(decision.details)
        now = utc_now()
        if scheduled_at is not None and scheduled_at > now:
            remaining = max(1.0, (scheduled_at - now).total_seconds())
            return HandlerResult(status="deferred", retry_after_seconds=remaining)

        adapter = self._registry.get(action.action_type)
        can_lookup = adapter is not None and adapter.capabilities.supports_outcome_lookup
        enqueued_recon = False

        # Safe escalation path: for UNKNOWN executions with lookup-capable adapters, enqueue
        # a dedicated reconciliation job. Never convert WAIT to RETRY or execute externally.
        if execution.status == ExecutionState.UNKNOWN.value and can_lookup:
            recon_id = self._job_repo.enqueue_idempotent(
                session,
                job_type=BackgroundJobType.UNKNOWN_EXECUTION_RECONCILIATION,
                dedup_key=f"recon:{execution.id}",
                execution_id=execution.id,
                action_request_id=action.id,
                max_attempts=self._settings.worker_max_job_attempts,
            )
            enqueued_recon = recon_id is not None

        _record_audit(
            session,
            self._audit_repo,
            event_type="worker.wait_recovery_evaluated",
            description=(
                "Evaluated due WAIT recovery decision without executing external side effects."
            ),
            correlation_id=action.correlation_id,
            action_id=action.id,
            execution_id=execution.id,
            event_data={
                "job_id": str(job.id),
                "recovery_decision_id": str(decision.id),
                "decision_status": decision.status,
                "execution_status": execution.status,
                "supports_outcome_lookup": can_lookup,
                "reconciliation_enqueued": enqueued_recon,
            },
        )
        session.commit()
        return HandlerResult(
            status="wait_evaluated_recon_enqueued" if enqueued_recon else "wait_remains_deferred"
        )

    def _handle_worker_maintenance(self, session: Session, _job: ClaimedJob) -> HandlerResult:
        requeued, dead_lettered = self._job_repo.reclaim_expired_leases(
            session,
            limit=self._settings.worker_batch_size,
        )
        if requeued or dead_lettered:
            for item in requeued:
                self._metrics.inc("expired_leases_reclaimed")
                _record_audit(
                    session,
                    self._audit_repo,
                    event_type="worker.job_lease_reclaimed",
                    description="Expired worker job lease reclaimed and requeued.",
                    correlation_id=f"job_{item.id}",
                    action_id=item.action_request_id,
                    execution_id=item.execution_id,
                    event_data={
                        "job_id": str(item.id),
                        "job_type": item.job_type,
                        "attempt_count": item.attempt_count,
                        "claim_generation": item.claim_generation,
                    },
                )
            for item in dead_lettered:
                self._metrics.inc("expired_leases_dead_lettered")
                self._metrics.inc("jobs_dead_lettered")
                _record_audit(
                    session,
                    self._audit_repo,
                    event_type="worker.job_dead_lettered",
                    description="Expired worker job exceeded max attempts and was dead-lettered.",
                    correlation_id=f"job_{item.id}",
                    action_id=item.action_request_id,
                    execution_id=item.execution_id,
                    event_data={
                        "job_id": str(item.id),
                        "job_type": item.job_type,
                        "error_code": item.last_error_code,
                        "attempt_count": item.attempt_count,
                        "claim_generation": item.claim_generation,
                    },
                )
            session.commit()
        return HandlerResult(status=f"requeued:{len(requeued)},dead_lettered:{len(dead_lettered)}")
