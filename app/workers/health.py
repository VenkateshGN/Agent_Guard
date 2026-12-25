"""Thread-safe low-cardinality worker metrics and heartbeat health snapshot."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime

from app.core.metrics import (
    RECONCILIATION_OUTCOMES_TOTAL,
    WORKER_EXPIRED_LEASES_TOTAL,
    WORKER_HEARTBEAT_TIMESTAMP,
)
from app.db.base import utc_now


@dataclass(slots=True)
class WorkerMetrics:
    """Low-cardinality process-local counters exposed in worker health logs/snapshots."""

    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    jobs_completed: int = 0
    jobs_retried: int = 0
    jobs_dead_lettered: int = 0
    jobs_cancelled: int = 0
    job_failures: int = 0
    expired_leases_reclaimed: int = 0
    expired_leases_dead_lettered: int = 0
    stale_owner_rejections: int = 0
    reconciliation_outcomes: dict[str, int] = field(default_factory=dict)

    def inc(self, counter_name: str, delta: int = 1) -> None:
        with self._lock:
            current = getattr(self, counter_name)
            setattr(self, counter_name, int(current) + delta)
        if counter_name == "expired_leases_reclaimed":
            WORKER_EXPIRED_LEASES_TOTAL.labels(resolution="reclaimed").inc(delta)
        elif counter_name == "expired_leases_dead_lettered":
            WORKER_EXPIRED_LEASES_TOTAL.labels(resolution="dead_lettered").inc(delta)

    def record_reconciliation_outcome(self, outcome: str) -> None:
        with self._lock:
            self.reconciliation_outcomes[outcome] = self.reconciliation_outcomes.get(outcome, 0) + 1
        RECONCILIATION_OUTCOMES_TOTAL.labels(outcome=outcome).inc()

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            return {
                "jobs_completed": self.jobs_completed,
                "jobs_retried": self.jobs_retried,
                "jobs_dead_lettered": self.jobs_dead_lettered,
                "jobs_cancelled": self.jobs_cancelled,
                "job_failures": self.job_failures,
                "expired_leases_reclaimed": self.expired_leases_reclaimed,
                "expired_leases_dead_lettered": self.expired_leases_dead_lettered,
                "stale_owner_rejections": self.stale_owner_rejections,
                "reconciliation_outcomes": dict(self.reconciliation_outcomes),
            }


@dataclass(slots=True)
class WorkerHealthState:
    """Tracks worker process liveness, heartbeat timestamp, and active job count."""

    worker_id: str
    started_at: datetime = field(default_factory=utc_now)
    last_heartbeat_at: datetime = field(default_factory=utc_now)
    status: str = "starting"
    active_jobs: int = 0
    db_connected: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def mark_heartbeat(self, *, status: str, active_jobs: int, db_connected: bool) -> None:
        now = utc_now()
        with self._lock:
            self.last_heartbeat_at = now
            self.status = status
            self.active_jobs = active_jobs
            self.db_connected = db_connected
        WORKER_HEARTBEAT_TIMESTAMP.set(now.timestamp())

    def snapshot(self, *, job_counts: dict[str, int] | None = None) -> dict[str, object]:
        with self._lock:
            payload: dict[str, object] = {
                "worker_id": self.worker_id,
                "status": self.status,
                "started_at": self.started_at.isoformat(),
                "last_heartbeat_at": self.last_heartbeat_at.isoformat(),
                "active_jobs": self.active_jobs,
                "db_connected": self.db_connected,
            }
        if job_counts is not None:
            payload["job_counts"] = dict(job_counts)
        return payload
