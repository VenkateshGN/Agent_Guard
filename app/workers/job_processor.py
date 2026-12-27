"""Single-job execution coordinator with lease heartbeat and generation-fenced finalization."""

from __future__ import annotations

import time
from collections.abc import Callable

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.enums import AuditActorType
from app.core.logging import get_logger
from app.core.metrics import WORKER_JOB_DURATION_SECONDS, WORKER_JOBS_TOTAL
from app.core.telemetry import safe_span
from app.modules.audit.repository import AuditRepository
from app.workers.backoff import (
    CancelJobSignal,
    PermanentJobError,
    TransientJobError,
    compute_retry_delay_seconds,
)
from app.workers.health import WorkerMetrics
from app.workers.job_claim import BackgroundJobRepository
from app.workers.job_handlers import WorkerJobHandlers
from app.workers.lease import ClaimedJob, LeaseHeartbeat

logger = get_logger(__name__)

_WORKER_ACTOR_ID = "background-worker"


class JobProcessor:
    """Executes one claimed job outside the claim transaction with safe lease fencing."""

    def __init__(
        self,
        *,
        settings: Settings,
        session_factory: Callable[[], Session],
        job_repo: BackgroundJobRepository,
        audit_repo: AuditRepository,
        handlers: WorkerJobHandlers,
        metrics: WorkerMetrics,
    ) -> None:
        self._settings = settings
        self._session_factory = session_factory
        self._job_repo = job_repo
        self._audit_repo = audit_repo
        self._handlers = handlers
        self._metrics = metrics

    def _renew(self, job: ClaimedJob) -> bool:
        with self._session_factory() as session:
            return self._job_repo.renew_lease(
                session,
                job=job,
                lease_duration_seconds=self._settings.worker_lease_duration_seconds,
            )

    def _append_terminal_audit(
        self,
        *,
        job: ClaimedJob,
        event_type: str,
        description: str,
        error_code: str | None = None,
    ) -> None:
        try:
            with self._session_factory() as session:
                self._audit_repo.append(
                    session,
                    event_type=event_type,
                    actor_type=AuditActorType.SYSTEM,
                    actor_id=_WORKER_ACTOR_ID,
                    description=description,
                    correlation_id=f"job_{job.id}",
                    action_id=job.action_request_id,
                    execution_id=job.execution_id,
                    event_data={
                        "job_id": str(job.id),
                        "job_type": job.job_type.value,
                        "worker_id": job.claimed_by,
                        "claim_generation": job.claim_generation,
                        "attempt_count": job.attempt_count,
                        "recovery_decision_id": (
                            str(job.recovery_decision_id) if job.recovery_decision_id else None
                        ),
                        "error_code": error_code,
                    },
                )
                session.commit()
        except SQLAlchemyError as exc:
            logger.warning(
                "Failed writing worker audit event %s: %s",
                event_type,
                exc.__class__.__name__,
                extra={"job_id": str(job.id), "worker_id": job.claimed_by},
            )

    def process(self, job: ClaimedJob) -> str:
        """Process one claimed job and finalize with generation-fenced ownership check."""
        started = time.monotonic()
        heartbeat = LeaseHeartbeat(
            job=job,
            renew_fn=self._renew,
            interval_seconds=self._settings.worker_lease_renewal_interval_seconds,
            max_lifetime_seconds=self._settings.worker_max_job_lifetime_seconds,
        )
        heartbeat.start()

        log_base: dict[str, object] = {
            "worker_id": job.claimed_by,
            "job_id": str(job.id),
            "job_type": job.job_type.value,
            "attempt_count": job.attempt_count,
            "claim_generation": job.claim_generation,
            "execution_id": str(job.execution_id) if job.execution_id else None,
            "recovery_decision_id": (
                str(job.recovery_decision_id) if job.recovery_decision_id else None
            ),
        }

        try:
            with safe_span(
                f"worker.job.{job.job_type.value.lower()}",
                attributes={
                    "worker.job_type": job.job_type.value,
                    "worker.attempt": job.attempt_count,
                    "worker.claim_generation": job.claim_generation,
                },
            ):
                handler = self._handlers.get_handler(job.job_type)
                with self._session_factory() as session:
                    result = handler(session, job)

            if heartbeat.lease_lost:
                self._metrics.inc("stale_owner_rejections")
                WORKER_JOBS_TOTAL.labels(job_type=job.job_type.value, outcome="lease_lost").inc()
                logger.warning("Skipping completion after losing job lease", extra=log_base)
                return "lease_lost"

            # Deferred WAIT job woken slightly early -> schedule safely without burning retries.
            if result.retry_after_seconds is not None:
                with self._session_factory() as session:
                    updated = self._job_repo.defer_job(
                        session,
                        job=job,
                        delay_seconds=result.retry_after_seconds,
                        error_code="DEFERRED_SCHEDULE",
                        error_summary="Job deferred until immutable schedule timestamp.",
                    )
                if not updated:
                    self._metrics.inc("stale_owner_rejections")
                    return "stale_owner"
                WORKER_JOBS_TOTAL.labels(job_type=job.job_type.value, outcome="deferred").inc()
                return "deferred"

            with self._session_factory() as session:
                completed = self._job_repo.complete_job(session, job=job)
            if not completed:
                self._metrics.inc("stale_owner_rejections")
                logger.warning(
                    "Rejected stale-owner completion for background job",
                    extra=log_base,
                )
                return "stale_owner"

            self._metrics.inc("jobs_completed")
            elapsed_seconds = time.monotonic() - started
            WORKER_JOBS_TOTAL.labels(job_type=job.job_type.value, outcome="completed").inc()
            WORKER_JOB_DURATION_SECONDS.labels(job_type=job.job_type.value).observe(elapsed_seconds)
            duration_ms = round(elapsed_seconds * 1000.0, 2)
            logger.info(
                "Background job completed",
                extra={**log_base, "result": result.status, "duration_ms": duration_ms},
            )
            return "completed"

        except CancelJobSignal as sig:
            with self._session_factory() as session:
                cancelled = self._job_repo.cancel_job(
                    session,
                    job=job,
                    reason_code=sig.reason_code,
                    reason_summary=sig.summary,
                )
            if not cancelled:
                self._metrics.inc("stale_owner_rejections")
                return "stale_owner"
            self._metrics.inc("jobs_cancelled")
            self._append_terminal_audit(
                job=job,
                event_type="worker.job_cancelled",
                description=sig.summary,
                error_code=sig.reason_code,
            )
            logger.info(
                "Background job cancelled",
                extra={**log_base, "error_code": sig.reason_code},
            )
            return "cancelled"

        except PermanentJobError as exc:
            self._metrics.inc("job_failures")
            with self._session_factory() as session:
                dead = self._job_repo.dead_letter_job(
                    session,
                    job=job,
                    error_code=exc.code,
                    error_summary=exc.summary,
                )
            if not dead:
                self._metrics.inc("stale_owner_rejections")
                return "stale_owner"
            self._metrics.inc("jobs_dead_lettered")
            self._append_terminal_audit(
                job=job,
                event_type="worker.job_dead_lettered",
                description="Background job dead-lettered due to permanent error.",
                error_code=exc.code,
            )
            logger.error(
                "Background job permanently failed and dead-lettered",
                extra={**log_base, "error_code": exc.code},
            )
            return "dead_lettered"

        except Exception as exc:  # noqa: BLE001
            self._metrics.inc("job_failures")
            error_code = (
                exc.code if isinstance(exc, TransientJobError) else exc.__class__.__name__.upper()
            )
            error_summary = (
                exc.summary
                if isinstance(exc, TransientJobError)
                else f"Transient worker error: {exc.__class__.__name__}"
            )
            if job.attempt_count >= job.max_attempts:
                with self._session_factory() as session:
                    dead = self._job_repo.dead_letter_job(
                        session,
                        job=job,
                        error_code=error_code,
                        error_summary=error_summary,
                    )
                if not dead:
                    self._metrics.inc("stale_owner_rejections")
                    return "stale_owner"
                self._metrics.inc("jobs_dead_lettered")
                self._append_terminal_audit(
                    job=job,
                    event_type="worker.job_dead_lettered",
                    description="Background job exhausted retries and was dead-lettered.",
                    error_code=error_code,
                )
                logger.error(
                    "Background job exhausted max attempts and dead-lettered",
                    extra={**log_base, "error_code": error_code},
                )
                return "dead_lettered"

            delay = compute_retry_delay_seconds(
                attempt=job.attempt_count,
                base_seconds=self._settings.worker_backoff_base_seconds,
                max_seconds=self._settings.worker_backoff_max_seconds,
            )
            with self._session_factory() as session:
                retried = self._job_repo.retry_job(
                    session,
                    job=job,
                    delay_seconds=delay,
                    error_code=error_code,
                    error_summary=error_summary,
                )
            if not retried:
                self._metrics.inc("stale_owner_rejections")
                return "stale_owner"
            self._metrics.inc("jobs_retried")
            logger.warning(
                "Background job scheduled for retry",
                extra={
                    **log_base,
                    "error_code": error_code,
                    "retry_delay_seconds": round(delay, 2),
                },
            )
            return "retried"

        finally:
            heartbeat.stop()
