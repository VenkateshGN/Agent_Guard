"""Claimed job DTO and background lease heartbeat thread (Week 7 Step 7F)."""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from app.core.enums import BackgroundJobType
from app.core.logging import get_logger

logger = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class ClaimedJob:
    """Immutable snapshot of a claimed durable job carrying its ownership token."""

    id: UUID
    job_type: BackgroundJobType
    dedup_key: str
    execution_id: UUID | None
    action_request_id: UUID | None
    recovery_decision_id: UUID | None
    claimed_by: str
    claim_generation: int
    attempt_count: int
    max_attempts: int
    scheduled_at: datetime


class LeaseHeartbeat:
    """Periodically renews a claimed job lease only while this worker still owns it."""

    def __init__(
        self,
        *,
        job: ClaimedJob,
        renew_fn: Callable[[ClaimedJob], bool],
        interval_seconds: float,
    ) -> None:
        self._job = job
        self._renew_fn = renew_fn
        self._interval = interval_seconds
        self._stop_event = threading.Event()
        self._lease_lost = threading.Event()
        self._thread = threading.Thread(
            target=self._run,
            name=f"ag-lease-{str(job.id)[:8]}",
            daemon=True,
        )

    @property
    def lease_lost(self) -> bool:
        """Return True if lease renewal failed because another worker reclaimed the job."""
        return self._lease_lost.is_set()

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._thread.join(timeout=max(1.0, min(self._interval, 5.0)))

    def _run(self) -> None:
        while not self._stop_event.wait(timeout=self._interval):
            try:
                renewed = self._renew_fn(self._job)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Worker lease renewal error: %s",
                    exc.__class__.__name__,
                    extra={
                        "worker_id": self._job.claimed_by,
                        "job_id": str(self._job.id),
                        "claim_generation": self._job.claim_generation,
                    },
                )
                continue
            if not renewed:
                self._lease_lost.set()
                logger.warning(
                    "Worker lost job lease during heartbeat",
                    extra={
                        "worker_id": self._job.claimed_by,
                        "job_id": str(self._job.id),
                        "claim_generation": self._job.claim_generation,
                    },
                )
                return
