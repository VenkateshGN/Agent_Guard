"""PostgreSQL atomic claiming, idempotent enqueue, lease renewal, and state updates.

Uses ``SELECT ... FOR UPDATE SKIP LOCKED`` and PostgreSQL ``func.now()`` to avoid clock skew
across independent worker processes. Every mutation of a RUNNING job verifies both
``claimed_by`` and ``claim_generation`` so stale workers cannot overwrite reclaimed jobs.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import func, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.enums import BackgroundJobStatus, BackgroundJobType
from app.db.models.background_job import BackgroundJob
from app.workers.backoff import sanitize_error_code, sanitize_error_summary
from app.workers.lease import ClaimedJob
from app.workers.state_machine import validate_job_transition

_ACTIVE_STATUSES = (
    BackgroundJobStatus.PENDING.value,
    BackgroundJobStatus.RUNNING.value,
    BackgroundJobStatus.RETRY_WAIT.value,
)
_CLAIMABLE_STATUSES = (
    BackgroundJobStatus.PENDING.value,
    BackgroundJobStatus.RETRY_WAIT.value,
)


def _to_claimed_job(row: BackgroundJob) -> ClaimedJob:
    assert row.claimed_by is not None
    return ClaimedJob(
        id=row.id,
        job_type=BackgroundJobType(row.job_type),
        dedup_key=row.dedup_key,
        execution_id=row.execution_id,
        action_request_id=row.action_request_id,
        recovery_decision_id=row.recovery_decision_id,
        claimed_by=row.claimed_by,
        claim_generation=row.claim_generation,
        attempt_count=row.attempt_count,
        max_attempts=row.max_attempts,
        scheduled_at=row.scheduled_at,
    )


class BackgroundJobRepository:
    """Durable job persistence, atomic SKIP LOCKED claiming, and generation-fenced updates."""

    def enqueue_idempotent(
        self,
        session: Session,
        *,
        job_type: BackgroundJobType,
        dedup_key: str,
        max_attempts: int = 3,
        execution_id: UUID | None = None,
        action_request_id: UUID | None = None,
        recovery_decision_id: UUID | None = None,
        scheduled_at: datetime | None = None,
    ) -> UUID | None:
        """Insert a PENDING job iff no active job shares ``dedup_key`` (returns ID or None)."""
        if not dedup_key or len(dedup_key) > 160:
            raise ValueError("dedup_key must be 1..160 characters.")
        if max_attempts < 1:
            raise ValueError("max_attempts must be >= 1.")

        job_id = uuid4()
        ts_expr = scheduled_at if scheduled_at is not None else func.now()
        stmt = (
            pg_insert(BackgroundJob)
            .values(
                id=job_id,
                job_type=job_type.value,
                status=BackgroundJobStatus.PENDING.value,
                dedup_key=dedup_key,
                execution_id=execution_id,
                action_request_id=action_request_id,
                recovery_decision_id=recovery_decision_id,
                scheduled_at=ts_expr,
                next_attempt_at=ts_expr,
                claim_generation=0,
                attempt_count=0,
                max_attempts=max_attempts,
            )
            .on_conflict_do_nothing(
                index_elements=[BackgroundJob.dedup_key],
                index_where=text("status IN ('PENDING', 'RUNNING', 'RETRY_WAIT')"),
            )
            .returning(BackgroundJob.id)
        )
        inserted_id = session.execute(stmt).scalar_one_or_none()
        return inserted_id

    def claim_due_jobs(
        self,
        session: Session,
        *,
        worker_id: str,
        batch_size: int,
        lease_duration_seconds: float,
    ) -> list[ClaimedJob]:
        """Atomically claim up to ``batch_size`` due jobs using FOR UPDATE SKIP LOCKED."""
        if batch_size < 1:
            return []

        now_expr = func.now()
        stmt = (
            select(BackgroundJob)
            .where(
                BackgroundJob.status.in_(_CLAIMABLE_STATUSES),
                BackgroundJob.next_attempt_at <= now_expr,
            )
            .order_by(BackgroundJob.next_attempt_at.asc(), BackgroundJob.id.asc())
            .limit(batch_size)
            .with_for_update(skip_locked=True)
        )
        rows = list(session.execute(stmt).scalars().all())
        if not rows:
            session.rollback()
            return []

        db_now = session.execute(select(func.now())).scalar_one()
        lease_until = db_now + timedelta(seconds=lease_duration_seconds)
        claimed: list[ClaimedJob] = []

        for row in rows:
            validate_job_transition(row.status, BackgroundJobStatus.RUNNING)
            row.status = BackgroundJobStatus.RUNNING.value
            row.claimed_by = worker_id
            row.claimed_at = db_now
            row.lease_expires_at = lease_until
            row.attempt_count = row.attempt_count + 1
            row.claim_generation = row.claim_generation + 1
            row.updated_at = db_now
            session.add(row)
            claimed.append(_to_claimed_job(row))

        session.commit()
        return claimed

    def renew_lease(
        self,
        session: Session,
        *,
        job: ClaimedJob,
        lease_duration_seconds: float,
    ) -> bool:
        """Extend lease iff ``job`` is still RUNNING and owned by the exact claim generation."""
        db_now = session.execute(select(func.now())).scalar_one()
        lease_until = db_now + timedelta(seconds=lease_duration_seconds)
        stmt = (
            update(BackgroundJob)
            .where(
                BackgroundJob.id == job.id,
                BackgroundJob.status == BackgroundJobStatus.RUNNING.value,
                BackgroundJob.claimed_by == job.claimed_by,
                BackgroundJob.claim_generation == job.claim_generation,
            )
            .values(lease_expires_at=lease_until, updated_at=db_now)
            .returning(BackgroundJob.id)
        )
        updated = session.execute(stmt).scalar_one_or_none()
        session.commit()
        return updated is not None

    def reclaim_expired_leases(
        self,
        session: Session,
        *,
        limit: int = 100,
    ) -> tuple[list[BackgroundJob], list[BackgroundJob]]:
        """Reclaim expired RUNNING jobs safely with SKIP LOCKED.

        Returns ``(requeued_jobs, dead_lettered_jobs)`` as detached snapshots after commit.
        """
        stmt = (
            select(BackgroundJob)
            .where(
                BackgroundJob.status == BackgroundJobStatus.RUNNING.value,
                BackgroundJob.lease_expires_at.is_not(None),
                BackgroundJob.lease_expires_at <= func.now(),
            )
            .order_by(BackgroundJob.lease_expires_at.asc(), BackgroundJob.id.asc())
            .limit(limit)
            .with_for_update(skip_locked=True)
        )
        rows = list(session.execute(stmt).scalars().all())
        if not rows:
            session.rollback()
            return [], []

        db_now = session.execute(select(func.now())).scalar_one()
        requeued: list[BackgroundJob] = []
        dead_lettered: list[BackgroundJob] = []

        for row in rows:
            row.claim_generation = row.claim_generation + 1
            row.claimed_by = None
            row.claimed_at = None
            row.lease_expires_at = None
            row.updated_at = db_now
            if row.attempt_count >= row.max_attempts:
                validate_job_transition(row.status, BackgroundJobStatus.DEAD_LETTERED)
                row.status = BackgroundJobStatus.DEAD_LETTERED.value
                row.dead_lettered_at = max(db_now, row.created_at)
                row.last_error_code = "LEASE_EXHAUSTED"
                row.last_error_summary = (
                    "Job lease expired after reaching maximum configured attempts."
                )
                dead_lettered.append(row)
            else:
                validate_job_transition(row.status, BackgroundJobStatus.PENDING)
                row.status = BackgroundJobStatus.PENDING.value
                row.next_attempt_at = db_now
                row.last_error_code = "LEASE_EXPIRED"
                row.last_error_summary = (
                    "Job lease expired; requeued for safe eligibility re-evaluation."
                )
                requeued.append(row)
            session.add(row)

        session.commit()
        return requeued, dead_lettered

    def complete_job(self, session: Session, *, job: ClaimedJob) -> bool:
        """Mark job COMPLETED iff still owned by ``job.claimed_by`` and ``claim_generation``."""
        validate_job_transition(BackgroundJobStatus.RUNNING, BackgroundJobStatus.COMPLETED)
        db_now = session.execute(select(func.now())).scalar_one()
        stmt = (
            update(BackgroundJob)
            .where(
                BackgroundJob.id == job.id,
                BackgroundJob.status == BackgroundJobStatus.RUNNING.value,
                BackgroundJob.claimed_by == job.claimed_by,
                BackgroundJob.claim_generation == job.claim_generation,
            )
            .values(
                status=BackgroundJobStatus.COMPLETED.value,
                claimed_by=None,
                claimed_at=None,
                lease_expires_at=None,
                completed_at=func.greatest(db_now, BackgroundJob.created_at),
                updated_at=db_now,
            )
            .returning(BackgroundJob.id)
        )
        updated = session.execute(stmt).scalar_one_or_none()
        session.commit()
        return updated is not None

    def retry_job(
        self,
        session: Session,
        *,
        job: ClaimedJob,
        delay_seconds: float,
        error_code: str,
        error_summary: str,
    ) -> bool:
        """Move job to RETRY_WAIT iff still owned by exact worker & claim generation."""
        validate_job_transition(BackgroundJobStatus.RUNNING, BackgroundJobStatus.RETRY_WAIT)
        db_now = session.execute(select(func.now())).scalar_one()
        next_at = db_now + timedelta(seconds=max(0.0, delay_seconds))
        stmt = (
            update(BackgroundJob)
            .where(
                BackgroundJob.id == job.id,
                BackgroundJob.status == BackgroundJobStatus.RUNNING.value,
                BackgroundJob.claimed_by == job.claimed_by,
                BackgroundJob.claim_generation == job.claim_generation,
            )
            .values(
                status=BackgroundJobStatus.RETRY_WAIT.value,
                claimed_by=None,
                claimed_at=None,
                lease_expires_at=None,
                next_attempt_at=next_at,
                last_error_code=sanitize_error_code(error_code),
                last_error_summary=sanitize_error_summary(error_summary),
                updated_at=db_now,
            )
            .returning(BackgroundJob.id)
        )
        updated = session.execute(stmt).scalar_one_or_none()
        session.commit()
        return updated is not None

    def defer_job(
        self,
        session: Session,
        *,
        job: ClaimedJob,
        delay_seconds: float,
        error_code: str,
        error_summary: str,
    ) -> bool:
        """Defer a prematurely woken job without consuming retry budget or rewinding generation."""
        validate_job_transition(BackgroundJobStatus.RUNNING, BackgroundJobStatus.RETRY_WAIT)
        db_now = session.execute(select(func.now())).scalar_one()
        next_at = db_now + timedelta(seconds=max(0.0, delay_seconds))
        stmt = (
            update(BackgroundJob)
            .where(
                BackgroundJob.id == job.id,
                BackgroundJob.status == BackgroundJobStatus.RUNNING.value,
                BackgroundJob.claimed_by == job.claimed_by,
                BackgroundJob.claim_generation == job.claim_generation,
            )
            .values(
                status=BackgroundJobStatus.RETRY_WAIT.value,
                claimed_by=None,
                claimed_at=None,
                lease_expires_at=None,
                attempt_count=func.greatest(BackgroundJob.attempt_count - 1, 0),
                next_attempt_at=next_at,
                last_error_code=sanitize_error_code(error_code),
                last_error_summary=sanitize_error_summary(error_summary),
                updated_at=db_now,
            )
            .returning(BackgroundJob.id)
        )
        updated = session.execute(stmt).scalar_one_or_none()
        session.commit()
        return updated is not None

    def dead_letter_job(
        self,
        session: Session,
        *,
        job: ClaimedJob,
        error_code: str,
        error_summary: str,
    ) -> bool:
        """Move job to DEAD_LETTERED iff still owned by exact worker & claim generation."""
        validate_job_transition(BackgroundJobStatus.RUNNING, BackgroundJobStatus.DEAD_LETTERED)
        db_now = session.execute(select(func.now())).scalar_one()
        stmt = (
            update(BackgroundJob)
            .where(
                BackgroundJob.id == job.id,
                BackgroundJob.status == BackgroundJobStatus.RUNNING.value,
                BackgroundJob.claimed_by == job.claimed_by,
                BackgroundJob.claim_generation == job.claim_generation,
            )
            .values(
                status=BackgroundJobStatus.DEAD_LETTERED.value,
                claimed_by=None,
                claimed_at=None,
                lease_expires_at=None,
                dead_lettered_at=func.greatest(db_now, BackgroundJob.created_at),
                last_error_code=sanitize_error_code(error_code),
                last_error_summary=sanitize_error_summary(error_summary),
                updated_at=db_now,
            )
            .returning(BackgroundJob.id)
        )
        updated = session.execute(stmt).scalar_one_or_none()
        session.commit()
        return updated is not None

    def cancel_job(
        self,
        session: Session,
        *,
        job: ClaimedJob,
        reason_code: str,
        reason_summary: str,
    ) -> bool:
        """Cancel a RUNNING job iff still owned by exact worker & claim generation."""
        validate_job_transition(BackgroundJobStatus.RUNNING, BackgroundJobStatus.CANCELLED)
        db_now = session.execute(select(func.now())).scalar_one()
        stmt = (
            update(BackgroundJob)
            .where(
                BackgroundJob.id == job.id,
                BackgroundJob.status == BackgroundJobStatus.RUNNING.value,
                BackgroundJob.claimed_by == job.claimed_by,
                BackgroundJob.claim_generation == job.claim_generation,
            )
            .values(
                status=BackgroundJobStatus.CANCELLED.value,
                claimed_by=None,
                claimed_at=None,
                lease_expires_at=None,
                last_error_code=sanitize_error_code(reason_code),
                last_error_summary=sanitize_error_summary(reason_summary),
                updated_at=db_now,
            )
            .returning(BackgroundJob.id)
        )
        updated = session.execute(stmt).scalar_one_or_none()
        session.commit()
        return updated is not None

    def cancel_pending_job(
        self,
        session: Session,
        *,
        job_id: UUID,
        reason_code: str,
        reason_summary: str,
    ) -> bool:
        """Cancel a PENDING or RETRY_WAIT job when its target business record is ineligible."""
        db_now = session.execute(select(func.now())).scalar_one()
        stmt = (
            update(BackgroundJob)
            .where(
                BackgroundJob.id == job_id,
                BackgroundJob.status.in_(_CLAIMABLE_STATUSES),
            )
            .values(
                status=BackgroundJobStatus.CANCELLED.value,
                last_error_code=sanitize_error_code(reason_code),
                last_error_summary=sanitize_error_summary(reason_summary),
                updated_at=db_now,
            )
            .returning(BackgroundJob.id)
        )
        updated = session.execute(stmt).scalar_one_or_none()
        session.commit()
        return updated is not None

    def get_status_counts(self, session: Session) -> dict[str, int]:
        """Return bounded counts keyed by BackgroundJobStatus (low-cardinality metrics)."""
        counts = {status.value: 0 for status in BackgroundJobStatus}
        stmt = select(BackgroundJob.status, func.count(BackgroundJob.id)).group_by(
            BackgroundJob.status
        )
        for status_val, cnt in session.execute(stmt).all():
            counts[str(status_val)] = int(cnt)
        return counts
