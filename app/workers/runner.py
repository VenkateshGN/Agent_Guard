"""Independent synchronous background worker runner with bounded threadpool concurrency."""

from __future__ import annotations

import os
import socket
import threading
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import suppress
from uuid import uuid4

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.logging import get_logger
from app.core.metrics import WORKER_JOB_QUEUE_DEPTH
from app.modules.approvals.service import ApprovalService
from app.modules.audit.repository import AuditRepository
from app.modules.execution.adapters.registry import build_adapter_registry
from app.modules.execution.reconciliation import ReconciliationService
from app.modules.execution.recovery import StaleAttemptDetector
from app.workers.backoff import compute_retry_delay_seconds
from app.workers.health import WorkerHealthState, WorkerMetrics
from app.workers.job_claim import BackgroundJobRepository
from app.workers.job_handlers import WorkerJobHandlers
from app.workers.job_processor import JobProcessor
from app.workers.scheduler import DurableScheduler

logger = get_logger(__name__)


def build_default_worker_id() -> str:
    host = socket.gethostname()[:48]
    return f"worker-{host}-{os.getpid()}-{uuid4().hex[:8]}"


class WorkerRunner:
    """Runs scheduled enqueue + atomic SKIP LOCKED claim/process loops cleanly."""

    def __init__(
        self,
        *,
        settings: Settings,
        session_factory: Callable[[], Session],
        worker_id: str | None = None,
        job_repo: BackgroundJobRepository | None = None,
        scheduler: DurableScheduler | None = None,
        processor: JobProcessor | None = None,
    ) -> None:
        self.settings = settings
        self.worker_id = worker_id or build_default_worker_id()
        self._session_factory = session_factory
        self._job_repo = job_repo or BackgroundJobRepository()
        self.metrics = WorkerMetrics()
        self.health = WorkerHealthState(worker_id=self.worker_id)

        audit_repo = AuditRepository()
        registry = build_adapter_registry(settings)

        self._scheduler = scheduler or DurableScheduler(
            settings=settings,
            job_repo=self._job_repo,
            adapter_registry=registry,
        )
        handlers = WorkerJobHandlers(
            settings=settings,
            job_repo=self._job_repo,
            audit_repo=audit_repo,
            adapter_registry=registry,
            stale_detector=StaleAttemptDetector(audit_repo=audit_repo, settings=settings),
            reconciliation_service=ReconciliationService(
                audit_repo=audit_repo,
                adapter_registry=registry,
                settings=settings,
            ),
            approval_service=ApprovalService(audit_repo=audit_repo),
            metrics=self.metrics,
        )
        self._processor = processor or JobProcessor(
            settings=settings,
            session_factory=session_factory,
            job_repo=self._job_repo,
            audit_repo=audit_repo,
            handlers=handlers,
            metrics=self.metrics,
        )
        self._stop_event = threading.Event()
        self._in_flight: set[Future[str]] = set()
        self._executor: ThreadPoolExecutor | None = None
        self._db_error_streak = 0

    def request_stop(self) -> None:
        """Signal the runner loop to drain in-flight jobs and exit gracefully."""
        self._stop_event.set()

    def _prune_completed_futures(self) -> None:
        done = {fut for fut in self._in_flight if fut.done()}
        for fut in done:
            self._in_flight.discard(fut)
            try:
                fut.result()
            except Exception as exc:  # noqa: BLE001
                logger.error(
                    "Unexpected worker future error: %s",
                    exc.__class__.__name__,
                    extra={"worker_id": self.worker_id},
                )

    def run_once(self) -> int:
        """Execute one bounded schedule + claim + dispatch cycle (useful for tests & loops)."""
        self._prune_completed_futures()
        available_slots = self.settings.worker_max_concurrency - len(self._in_flight)
        if available_slots <= 0:
            self.health.mark_heartbeat(
                status="saturated",
                active_jobs=len(self._in_flight),
                db_connected=True,
            )
            return 0

        with self._session_factory() as session:
            enqueued = self._scheduler.schedule_due_jobs(session)
            if enqueued:
                logger.info(
                    "Scheduler enqueued background jobs",
                    extra={"worker_id": self.worker_id, "enqueued": enqueued},
                )

        batch_limit = min(self.settings.worker_batch_size, available_slots)
        with self._session_factory() as session:
            claimed = self._job_repo.claim_due_jobs(
                session,
                worker_id=self.worker_id,
                batch_size=batch_limit,
                lease_duration_seconds=self.settings.worker_lease_duration_seconds,
            )

        # Refresh durable PostgreSQL queue & dead-letter gauges for Prometheus scraping.
        with suppress(SQLAlchemyError):
            with self._session_factory() as session:
                counts = self._job_repo.get_status_counts(session)
            for status_key, cnt in counts.items():
                WORKER_JOB_QUEUE_DEPTH.labels(status=status_key).set(cnt)

        if self._executor is not None:
            for job in claimed:
                self._in_flight.add(self._executor.submit(self._processor.process, job))
        else:
            for job in claimed:
                self._processor.process(job)

        self.health.mark_heartbeat(
            status="running",
            active_jobs=len(self._in_flight),
            db_connected=True,
        )
        self._db_error_streak = 0
        return len(claimed)

    def run_forever(self, *, max_cycles: int | None = None) -> None:
        """Run the durable worker loop until stop signal or optional ``max_cycles``."""
        if not self.settings.worker_enabled:
            logger.info(
                "Background worker is disabled (WORKER_ENABLED=false); exiting cleanly.",
                extra={"worker_id": self.worker_id},
            )
            self.health.mark_heartbeat(status="disabled", active_jobs=0, db_connected=False)
            return

        logger.info(
            "Starting AgentGuard background worker",
            extra={
                "worker_id": self.worker_id,
                "poll_interval_seconds": self.settings.worker_poll_interval_seconds,
                "max_concurrency": self.settings.worker_max_concurrency,
                "batch_size": self.settings.worker_batch_size,
            },
        )
        self._executor = ThreadPoolExecutor(
            max_workers=self.settings.worker_max_concurrency,
            thread_name_prefix="ag-worker",
        )
        cycles = 0
        try:
            while not self._stop_event.is_set():
                if max_cycles is not None and cycles >= max_cycles:
                    break
                cycles += 1
                try:
                    self.run_once()
                    wait_seconds = self.settings.worker_poll_interval_seconds
                except (SQLAlchemyError, OSError) as exc:
                    self._db_error_streak += 1
                    self.health.mark_heartbeat(
                        status="degraded_db",
                        active_jobs=len(self._in_flight),
                        db_connected=False,
                    )
                    wait_seconds = compute_retry_delay_seconds(
                        attempt=self._db_error_streak,
                        base_seconds=self.settings.worker_poll_interval_seconds,
                        max_seconds=min(60.0, self.settings.worker_backoff_max_seconds),
                    )
                    logger.warning(
                        "Worker database error (%s); backing off before retry",
                        exc.__class__.__name__,
                        extra={
                            "worker_id": self.worker_id,
                            "retry_delay_seconds": round(wait_seconds, 2),
                        },
                    )
                self._stop_event.wait(timeout=wait_seconds)
        finally:
            self.health.mark_heartbeat(
                status="stopping",
                active_jobs=len(self._in_flight),
                db_connected=False,
            )
            if self._executor is not None:
                self._executor.shutdown(wait=True, cancel_futures=False)
                self._executor = None
            self._prune_completed_futures()
            self.health.mark_heartbeat(status="stopped", active_jobs=0, db_connected=False)
            logger.info(
                "AgentGuard background worker stopped cleanly",
                extra={"worker_id": self.worker_id, "metrics": self.metrics.snapshot()},
            )
