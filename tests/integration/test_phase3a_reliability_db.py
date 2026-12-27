"""Live PostgreSQL 16 integration tests for Week 9 Step 9C Phase 3A."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import pytest
from pydantic import SecretStr
from sqlalchemy import delete, select, update

from app.core.config import Settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    BackgroundJobStatus,
    BackgroundJobType,
    ExecutionAttemptStatus,
    ExecutionState,
)
from app.core.exceptions import ConflictError
from app.db.base import utc_now
from app.db.models.action_request import ActionRequest
from app.db.models.agent import Agent
from app.db.models.audit_event import AuditEvent
from app.db.models.background_job import BackgroundJob
from app.db.models.execution import Execution
from app.db.models.execution_attempt import ExecutionAttempt
from app.db.session import get_session_factory
from app.modules.audit.repository import AuditRepository
from app.modules.diagnosis.service import FailureDiagnosisService
from app.modules.execution.adapters import (
    AdapterCapabilities,
    AdapterRegistry,
    MockExecutionAdapter,
    ReconciliationOutcome,
)
from app.modules.execution.reconciliation import ReconciliationService
from app.modules.execution.recovery import StaleAttemptDetector
from app.workers import BackgroundJobRepository, JobProcessor, WorkerJobHandlers, WorkerMetrics
from app.workers.backoff import TransientJobError

pytestmark = pytest.mark.integration


def _settings(**overrides) -> Settings:
    defaults = {
        "_env_file": None,
        "database_url": SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        "api_key_pepper": SecretStr("p" * 40),
        "execution_timeout_seconds": 10.0,
        "stale_attempt_grace_seconds": 30.0,
        "reconciliation_backoff_seconds": 30.0,
        "reconciliation_max_attempts": 3,
        "worker_batch_size": 10,
        "worker_max_job_attempts": 2,
        "worker_lease_duration_seconds": 30.0,
        "worker_lease_renewal_interval_seconds": 10.0,
        "worker_max_job_lifetime_seconds": 60.0,
        "worker_backoff_base_seconds": 1.0,
        "worker_backoff_max_seconds": 10.0,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _cleanup(*, agent_ids: list[UUID] | None = None, job_ids: list[UUID] | None = None) -> None:
    with get_session_factory()() as s:
        if job_ids:
            corr_ids = [f"job_{jid}" for jid in job_ids]
            s.execute(delete(AuditEvent).where(AuditEvent.correlation_id.in_(corr_ids)))
            s.execute(delete(BackgroundJob).where(BackgroundJob.id.in_(job_ids)))
        if agent_ids:
            action_ids = list(
                s.execute(select(ActionRequest.id).where(ActionRequest.agent_id.in_(agent_ids)))
                .scalars()
                .all()
            )
            if action_ids:
                exec_ids = list(
                    s.execute(select(Execution.id).where(Execution.action_id.in_(action_ids)))
                    .scalars()
                    .all()
                )
                if exec_ids:
                    s.execute(delete(BackgroundJob).where(BackgroundJob.execution_id.in_(exec_ids)))
                    s.execute(delete(AuditEvent).where(AuditEvent.execution_id.in_(exec_ids)))
                    s.execute(
                        delete(ExecutionAttempt).where(ExecutionAttempt.execution_id.in_(exec_ids))
                    )
                    s.execute(delete(Execution).where(Execution.id.in_(exec_ids)))
                s.execute(
                    delete(BackgroundJob).where(BackgroundJob.action_request_id.in_(action_ids))
                )
                s.execute(delete(AuditEvent).where(AuditEvent.action_id.in_(action_ids)))
                s.execute(delete(ActionRequest).where(ActionRequest.id.in_(action_ids)))
            s.execute(delete(AuditEvent).where(AuditEvent.agent_id.in_(agent_ids)))
            s.execute(delete(Agent).where(Agent.id.in_(agent_ids)))
        s.commit()


def _seed_started_execution(
    *,
    agent_id: UUID,
    adapter_name: str,
    started_at: datetime,
    exec_status: ExecutionState = ExecutionState.EXECUTING,
    attempt_status: ExecutionAttemptStatus = ExecutionAttemptStatus.STARTED,
) -> tuple[UUID, UUID, UUID]:
    suffix = uuid4().hex[:10]
    with get_session_factory()() as s:
        action = ActionRequest(
            agent_id=agent_id,
            action_type="payment.refund",
            name="phase3a-test",
            description="Phase 3A reliability test",
            requested_payload={"amount": 100, "currency": "USD"},
            context={},
            idempotency_key=f"p3a_act_{suffix}",
            status=ActionState.EXECUTING.value,
            correlation_id=f"corr_p3a_{suffix}",
        )
        s.add(action)
        s.flush()
        execution = Execution(
            action_id=action.id,
            status=exec_status.value,
            idempotency_key=f"ag_exec_p3a_{suffix}",
            started_at=started_at,
        )
        s.add(execution)
        s.flush()
        attempt = ExecutionAttempt(
            execution_id=execution.id,
            attempt_number=1,
            status=attempt_status.value,
            started_at=started_at,
            completed_at=started_at
            if attempt_status is not ExecutionAttemptStatus.STARTED
            else None,
            request_metadata={"adapter": adapter_name},
        )
        s.add(attempt)
        s.commit()
        return action.id, execution.id, attempt.id


def _seed_agent() -> UUID:
    suffix = uuid4().hex[:10]
    with get_session_factory()() as s:
        agent = Agent(
            name=f"phase3a-agent-{suffix}",
            environment=AgentEnvironment.DEVELOPMENT.value,
            status=AgentStatus.ACTIVE.value,
        )
        s.add(agent)
        s.commit()
        return agent.id


def test_stale_detector_and_diagnosis_respect_per_adapter_timeout_overrides() -> None:
    """M-10.2: Long override is NOT swept prematurely; short override IS swept."""
    agent_id = _seed_agent()
    now = utc_now()
    # Elapsed = 50s:
    # - default (10 + 30 = 40s) would sweep
    # - slow-adapter (60 + 30 = 90s) must NOT sweep
    # - fast-adapter (2 + 30 = 32s) MUST sweep (even though elapsed=35s < default 40s!)
    try:
        _, slow_exec_id, slow_att_id = _seed_started_execution(
            agent_id=agent_id,
            adapter_name="slow-adapter",
            started_at=now - timedelta(seconds=50),
        )
        _, fast_exec_id, fast_att_id = _seed_started_execution(
            agent_id=agent_id,
            adapter_name="fast-adapter",
            started_at=now - timedelta(seconds=35),
        )

        settings = _settings(
            execution_timeout_seconds=10.0,
            stale_attempt_grace_seconds=30.0,
            execution_adapter_timeout_overrides={"slow-adapter": 60.0, "fast-adapter": 2.0},
        )
        detector = StaleAttemptDetector(settings=settings)
        diag_svc = FailureDiagnosisService(settings=settings)

        with get_session_factory()() as s:
            slow_diag = diag_svc.diagnose_for_reviewer(s, execution_id=slow_exec_id)
            fast_diag = diag_svc.diagnose_for_reviewer(s, execution_id=fast_exec_id)
            assert not any(e.code == "STALE_STARTED_ATTEMPT" for e in slow_diag.evidence)
            assert any(e.code == "STALE_STARTED_ATTEMPT" for e in fast_diag.evidence)

            sweep = detector.sweep_stale(s, limit=50)
            assert fast_exec_id in sweep.execution_ids
            assert slow_exec_id not in sweep.execution_ids

        with get_session_factory()() as s:
            assert s.get(Execution, fast_exec_id).status == ExecutionState.UNKNOWN.value
            assert (
                s.get(ExecutionAttempt, fast_att_id).status == ExecutionAttemptStatus.UNKNOWN.value
            )
            assert s.get(Execution, slow_exec_id).status == ExecutionState.EXECUTING.value
            assert (
                s.get(ExecutionAttempt, slow_att_id).status == ExecutionAttemptStatus.STARTED.value
            )
    finally:
        _cleanup(agent_ids=[agent_id])


def test_stale_detector_sql_per_adapter_cutoff_prevents_batch_starvation() -> None:
    """M-10.2: Non-stale default/long/missing attempts cannot starve stale short-timeout rows."""
    agent_id = _seed_agent()
    now = utc_now()
    default_exec_ids = [
        UUID("00000000-0000-0000-0000-000000000001"),
        UUID("00000000-0000-0000-0000-000000000002"),
        UUID("00000000-0000-0000-0000-000000000003"),
    ]
    fast_exec_id = UUID("ffffffff-ffff-ffff-ffff-fffffffffff1")
    missing_fresh_exec_id = UUID("00000000-0000-0000-0000-000000000004")
    unknown_fresh_exec_id = UUID("00000000-0000-0000-0000-000000000005")
    slow_fresh_exec_id = UUID("00000000-0000-0000-0000-000000000006")
    null_stale_exec_id = UUID("ffffffff-ffff-ffff-ffff-fffffffffff2")
    empty_stale_exec_id = UUID("ffffffff-ffff-ffff-ffff-fffffffffff3")

    def _seed_exact(
        session,
        *,
        exec_id: UUID,
        started_at: datetime,
        request_metadata: dict[str, object],
        label: str,
    ) -> None:
        suffix = uuid4().hex[:8]
        action = ActionRequest(
            agent_id=agent_id,
            action_type="payment.refund",
            name=f"m102-{label}",
            requested_payload={"amount": 100, "currency": "USD"},
            context={},
            idempotency_key=f"m102_{label}_{suffix}",
            status=ActionState.EXECUTING.value,
            correlation_id=f"corr_m102_{label}_{suffix}",
        )
        session.add(action)
        session.flush()
        execution = Execution(
            id=exec_id,
            action_id=action.id,
            status=ExecutionState.EXECUTING.value,
            idempotency_key=f"ag_exec_m102_{label}_{suffix}",
            started_at=started_at,
        )
        session.add(execution)
        session.flush()
        session.add(
            ExecutionAttempt(
                execution_id=execution.id,
                attempt_number=1,
                status=ExecutionAttemptStatus.STARTED.value,
                started_at=started_at,
                request_metadata=request_metadata,
            )
        )

    try:
        with get_session_factory()() as s:
            # 3 non-stale default-adapter attempts (35s < default 40s) with lowest UUIDs.
            for idx, eid in enumerate(default_exec_ids):
                _seed_exact(
                    s,
                    exec_id=eid,
                    started_at=now - timedelta(seconds=35),
                    request_metadata={"adapter": "default-adapter"},
                    label=f"def-{idx}",
                )
            # Non-stale missing/unknown/slow attempts must stay STARTED.
            _seed_exact(
                s,
                exec_id=missing_fresh_exec_id,
                started_at=now - timedelta(seconds=35),
                request_metadata={},
                label="missing-fresh",
            )
            _seed_exact(
                s,
                exec_id=unknown_fresh_exec_id,
                started_at=now - timedelta(seconds=35),
                request_metadata={"adapter": "unknown-adapter"},
                label="unknown-fresh",
            )
            _seed_exact(
                s,
                exec_id=slow_fresh_exec_id,
                started_at=now - timedelta(seconds=45),
                request_metadata={"adapter": "slow-adapter"},
                label="slow-fresh",
            )
            # Genuinely stale rows:
            # - fast-adapter: 35s > 2+30=32s (high UUID, younger than 45s rows)
            # - null/empty adapter metadata: 45s > default 10+30=40s
            _seed_exact(
                s,
                exec_id=fast_exec_id,
                started_at=now - timedelta(seconds=35),
                request_metadata={"adapter": "fast-adapter"},
                label="fast-stale",
            )
            _seed_exact(
                s,
                exec_id=null_stale_exec_id,
                started_at=now - timedelta(seconds=45),
                request_metadata={"adapter": None},
                label="null-stale",
            )
            _seed_exact(
                s,
                exec_id=empty_stale_exec_id,
                started_at=now - timedelta(seconds=45),
                request_metadata={"adapter": ""},
                label="empty-stale",
            )
            s.commit()

        settings = _settings(
            execution_timeout_seconds=10.0,
            stale_attempt_grace_seconds=30.0,
            execution_adapter_timeout_overrides={"fast-adapter": 2.0, "slow-adapter": 60.0},
        )
        detector = StaleAttemptDetector(settings=settings)

        # Single sweep with limit=3 MUST find all 3 genuinely stale rows and NONE of the
        # 6 non-stale rows despite their lower UUIDs.
        with get_session_factory()() as s:
            sweep = detector.sweep_stale(s, limit=3)
            assert sweep.marked_unknown_count == 3
            assert set(sweep.execution_ids) == {
                null_stale_exec_id,
                empty_stale_exec_id,
                fast_exec_id,
            }
            # Oldest genuinely stale rows (45s) come before younger fast-adapter row (35s).
            assert sweep.execution_ids[2] == fast_exec_id

        with get_session_factory()() as s:
            for eid in (null_stale_exec_id, empty_stale_exec_id, fast_exec_id):
                assert s.get(Execution, eid).status == ExecutionState.UNKNOWN.value
            for eid in (
                *default_exec_ids,
                missing_fresh_exec_id,
                unknown_fresh_exec_id,
                slow_fresh_exec_id,
            ):
                assert s.get(Execution, eid).status == ExecutionState.EXECUTING.value
    finally:
        _cleanup(agent_ids=[agent_id])


def test_reconciliation_absent_enforces_backoff_without_authorizing_retry() -> None:
    """M-10.4: ABSENT records next_retry_at, enforces backoff, and stays UNKNOWN after expiry."""
    agent_id = _seed_agent()
    try:
        _, exec_id, _ = _seed_started_execution(
            agent_id=agent_id,
            adapter_name="mock-adapter",
            started_at=utc_now() - timedelta(seconds=60),
            exec_status=ExecutionState.UNKNOWN,
            attempt_status=ExecutionAttemptStatus.UNKNOWN,
        )
        adapter = MockExecutionAdapter(
            capabilities=AdapterCapabilities(
                supports_outcome_lookup=True,
                supports_authoritative_absence=True,
                supports_retry_after_absent=True,
            ),
            reconcile_resolver=lambda _k, _r: ReconciliationOutcome.ABSENT,
        )
        settings = _settings(reconciliation_backoff_seconds=30.0, reconciliation_max_attempts=3)
        rec_svc = ReconciliationService(
            adapter_registry=AdapterRegistry(adapters=(adapter,)),
            settings=settings,
        )

        with get_session_factory()() as s:
            first = rec_svc.reconcile_execution(s, execution_id=exec_id)
            assert first.outcome is ReconciliationOutcome.ABSENT
            assert first.execution_status is ExecutionState.UNKNOWN
            assert first.action_status is ActionState.EXECUTING

            absent_ev = s.execute(
                select(AuditEvent).where(
                    AuditEvent.execution_id == exec_id,
                    AuditEvent.event_type == "execution.reconciliation_absent",
                )
            ).scalar_one()
            next_retry_raw = (absent_ev.event_data or {}).get("next_retry_at")
            assert isinstance(next_retry_raw, str)
            next_retry_dt = datetime.fromisoformat(next_retry_raw)
            assert next_retry_dt > utc_now()

            # Immediate repeat MUST be rejected with RECONCILIATION_BACKOFF_ACTIVE.
            with pytest.raises(ConflictError) as exc_info:
                rec_svc.reconcile_execution(s, execution_id=exec_id)
            assert exc_info.value.code == "RECONCILIATION_BACKOFF_ACTIVE"
            assert adapter.reconcile_count == 1

            # Expire backoff window directly in audit event_data to simulate waiting 30s.
            expired_iso = (datetime.now(UTC) - timedelta(seconds=5)).isoformat()
            s.execute(
                update(AuditEvent)
                .where(AuditEvent.id == absent_ev.id)
                .values(event_data={**absent_ev.event_data, "next_retry_at": expired_iso})
            )
            s.commit()

            # Repeat succeeds again, STILL stays UNKNOWN (does NOT auto-retry or escalate).
            second = rec_svc.reconcile_execution(s, execution_id=exec_id)
            assert second.outcome is ReconciliationOutcome.ABSENT
            assert second.execution_status is ExecutionState.UNKNOWN
            assert second.action_status is ActionState.EXECUTING
            assert adapter.reconcile_count == 2
    finally:
        _cleanup(agent_ids=[agent_id])


def test_expired_lease_reclamation_and_stale_worker_fencing() -> None:
    """M-10.5: Stale worker cannot commit after lease expiry and reclamation by worker 2."""
    repo = BackgroundJobRepository()
    dedup = f"phase3a-fence:{uuid4().hex}"
    job_ids: list[UUID] = []
    try:
        with get_session_factory()() as s:
            job_id = repo.enqueue_idempotent(
                s,
                job_type=BackgroundJobType.STALE_EXECUTION_SCAN,
                dedup_key=dedup,
                max_attempts=3,
            )
            assert job_id is not None
            job_ids.append(job_id)
            s.commit()

            claimed1 = repo.claim_due_jobs(
                s,
                worker_id="worker-old",
                batch_size=10,
                lease_duration_seconds=30.0,
            )
            mine1 = next(j for j in claimed1 if j.id == job_id)
            assert mine1.claim_generation == 1

            # Expire worker-old's lease (preserving claimed_at <= lease_expires_at constraint).
            past = utc_now()
            s.execute(
                update(BackgroundJob)
                .where(BackgroundJob.id == job_id)
                .values(
                    claimed_at=past - timedelta(seconds=10),
                    lease_expires_at=past - timedelta(seconds=5),
                )
            )
            s.commit()

            requeued, dead_lettered = repo.reclaim_expired_leases(s)
            assert any(j.id == job_id for j in requeued)
            assert dead_lettered == []

            claimed2 = repo.claim_due_jobs(
                s,
                worker_id="worker-new",
                batch_size=10,
                lease_duration_seconds=30.0,
            )
            mine2 = next(j for j in claimed2 if j.id == job_id)
            assert mine2.claim_generation == 3

            # Stale worker MUST be fenced out from renew, defer, and complete.
            assert repo.renew_lease(s, job=mine1, lease_duration_seconds=30.0) is False
            assert (
                repo.defer_job(
                    s,
                    job=mine1,
                    delay_seconds=5.0,
                    error_code="DEFERRED_SCHEDULE",
                    error_summary="stale defer",
                )
                is False
            )
            assert repo.complete_job(s, job=mine1) is False

            # Current owner completes cleanly.
            assert repo.complete_job(s, job=mine2) is True
            refreshed = s.get(BackgroundJob, job_id)
            assert refreshed.status == BackgroundJobStatus.COMPLETED.value
            assert refreshed.claim_generation == 3
    finally:
        _cleanup(job_ids=job_ids)


def test_wait_recovery_defer_preserves_attempt_budget_and_monotonic_generation() -> None:
    """M-10.6: Early deferral rolls back attempt_count while keeping claim_generation monotonic."""
    repo = BackgroundJobRepository()
    dedup = f"phase3a-defer:{uuid4().hex}"
    job_ids: list[UUID] = []
    try:
        with get_session_factory()() as s:
            job_id = repo.enqueue_idempotent(
                s,
                job_type=BackgroundJobType.WAIT_RECOVERY,
                dedup_key=dedup,
                max_attempts=2,
            )
            assert job_id is not None
            job_ids.append(job_id)
            s.commit()

        # Simulate 3 early wakeups; attempt_count must return to 0 each time.
        for expected_gen in range(1, 4):
            with get_session_factory()() as s:
                claimed = repo.claim_due_jobs(
                    s,
                    worker_id="worker-defer",
                    batch_size=10,
                    lease_duration_seconds=30.0,
                )
                mine = next(j for j in claimed if j.id == job_id)
                assert mine.attempt_count == 1
                assert mine.claim_generation == expected_gen

                assert repo.defer_job(
                    s,
                    job=mine,
                    delay_seconds=0.0,
                    error_code="DEFERRED_SCHEDULE",
                    error_summary="Job deferred until immutable schedule timestamp.",
                )
                refreshed = s.get(BackgroundJob, job_id)
                assert refreshed.status == BackgroundJobStatus.RETRY_WAIT.value
                assert refreshed.attempt_count == 0
                assert refreshed.claim_generation == expected_gen
                assert refreshed.claimed_by is None
                assert refreshed.lease_expires_at is None

        # Now real transient failures MUST still get the full max_attempts=2 retry budget.
        handlers = MagicMock(spec=WorkerJobHandlers)
        handlers.get_handler.return_value = lambda _s, _j: (_ for _ in ()).throw(
            TransientJobError("TEMP_FAIL", "transient failure")
        )
        proc = JobProcessor(
            settings=_settings(worker_max_job_attempts=2, worker_backoff_base_seconds=0.1),
            session_factory=get_session_factory(),
            job_repo=repo,
            audit_repo=AuditRepository(),
            handlers=handlers,
            metrics=WorkerMetrics(),
        )
        # Attempt 1 -> RETRY_WAIT
        with get_session_factory()() as s:
            mine = next(
                j
                for j in repo.claim_due_jobs(
                    s,
                    worker_id="worker-defer",
                    batch_size=10,
                    lease_duration_seconds=30.0,
                )
                if j.id == job_id
            )
        assert mine.attempt_count == 1
        assert mine.claim_generation == 4
        assert proc.process(mine) == "retried"

        with get_session_factory()() as s:
            s.execute(
                update(BackgroundJob)
                .where(BackgroundJob.id == job_id)
                .values(next_attempt_at=utc_now() - timedelta(seconds=1))
            )
            s.commit()
            mine = next(
                j
                for j in repo.claim_due_jobs(
                    s,
                    worker_id="worker-defer",
                    batch_size=10,
                    lease_duration_seconds=30.0,
                )
                if j.id == job_id
            )
        assert mine.attempt_count == 2
        assert mine.claim_generation == 5
        assert proc.process(mine) == "dead_lettered"
    finally:
        _cleanup(job_ids=job_ids)
