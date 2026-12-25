"""Durable PostgreSQL-backed background worker and scheduler (Week 7 Step 7F)."""

from app.workers.backoff import (
    CancelJobSignal,
    PermanentJobError,
    TransientJobError,
    compute_retry_delay_seconds,
    sanitize_error_code,
    sanitize_error_summary,
)
from app.workers.health import WorkerHealthState, WorkerMetrics
from app.workers.job_claim import BackgroundJobRepository
from app.workers.job_handlers import HandlerResult, WorkerJobHandlers
from app.workers.job_processor import JobProcessor
from app.workers.lease import ClaimedJob, LeaseHeartbeat
from app.workers.runner import WorkerRunner
from app.workers.scheduler import DurableScheduler, extract_wait_schedule_at
from app.workers.state_machine import (
    ALLOWED_JOB_TRANSITIONS,
    TERMINAL_JOB_STATUSES,
    InvalidJobTransitionError,
    validate_job_transition,
)

__all__ = [
    "ALLOWED_JOB_TRANSITIONS",
    "TERMINAL_JOB_STATUSES",
    "BackgroundJobRepository",
    "CancelJobSignal",
    "ClaimedJob",
    "DurableScheduler",
    "HandlerResult",
    "InvalidJobTransitionError",
    "JobProcessor",
    "LeaseHeartbeat",
    "PermanentJobError",
    "TransientJobError",
    "WorkerHealthState",
    "WorkerJobHandlers",
    "WorkerMetrics",
    "WorkerRunner",
    "compute_retry_delay_seconds",
    "extract_wait_schedule_at",
    "sanitize_error_code",
    "sanitize_error_summary",
    "validate_job_transition",
]
