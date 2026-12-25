"""Live PostgreSQL 16 integration, concurrency, lease, reconciliation & safety tests (Step 7F)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from pydantic import SecretStr
from sqlalchemy import delete, select, text, update

from app.core.config import Settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    ApprovalStatus,
    BackgroundJobStatus,
    BackgroundJobType,
    ExecutionAttemptStatus,
    ExecutionState,
    RecoveryAction,
    RecoveryDecisionStatus,
)
from app.db.base import utc_now
from app.db.models.action_request import ActionRequest
from app.db.models.agent import Agent
from app.db.models.approval import Approval
from app.db.models.audit_event import AuditEvent
from app.db.models.background_job import BackgroundJob
from app.db.models.execution import Execution
from app.db.models.execution_attempt import ExecutionAttempt
from app.db.models.recovery_decision import RecoveryDecision
from app.db.session import get_session_factory
from app.modules.approvals.dependencies import AuthenticatedReviewer
from app.modules.approvals.service import ApprovalService
from app.modules.audit.repository import AuditRepository
from app.modules.execution.adapters import (
    AdapterCapabilities,
    AdapterRegistry,
    ReconciliationOutcome,
)
from app.modules.execution.reconciliation import ReconciliationService
from app.modules.execution.recovery import StaleAttemptDetector
from app.workers import (
    BackgroundJobRepository,
    DurableScheduler,
    JobProcessor,
    WorkerJobHandlers,
    WorkerMetrics,
)

pytestmark = pytest.mark.integration


def _settings(**overrides) -> Settings:
    defaults = {
        "_env_file": None,
        "database_url": SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        "api_key_pepper": SecretStr("p" * 40),
        "execution_timeout_seconds": 1.0,
        "stale_attempt_grace_seconds": 1.0,
        "reconciliation_backoff_seconds": 1.0,
        "reconciliation_max_attempts": 3,
        "worker_batch_size": 20,
        "worker_max_job_attempts": 3,
        "worker_lease_duration_seconds": 30.0,
        "worker_lease_renewal_interval_seconds": 10.0,
        "worker_backoff_base_seconds": 1.0,
        "worker_backoff_max_seconds": 10.0,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _cleanup(
    *,
    agent_ids: list[UUID] | None = None,
    job_ids: list[UUID] | None = None,
    dedup_prefixes: list[str] | None = None,
) -> None:
    with get_session_factory()() as s:
        if job_ids:
            s.execute(delete(BackgroundJob).where(BackgroundJob.id.in_(job_ids)))
        if dedup_prefixes:
            for pfx in dedup_prefixes:
                s.execute(delete(BackgroundJob).where(BackgroundJob.dedup_key.like(f"{pfx}%")))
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
                        delete(RecoveryDecision).where(RecoveryDecision.execution_id.in_(exec_ids))
                    )
                    s.execute(
                        delete(ExecutionAttempt).where(ExecutionAttempt.execution_id.in_(exec_ids))
                    )
                    s.execute(delete(Execution).where(Execution.id.in_(exec_ids)))
                s.execute(
                    delete(BackgroundJob).where(BackgroundJob.action_request_id.in_(action_ids))
                )
                s.execute(delete(AuditEvent).where(AuditEvent.action_id.in_(action_ids)))
                s.execute(delete(Approval).where(Approval.action_id.in_(action_ids)))
                s.execute(delete(ActionRequest).where(ActionRequest.id.in_(action_ids)))
            s.execute(delete(AuditEvent).where(AuditEvent.agent_id.in_(agent_ids)))
            s.execute(delete(Agent).where(Agent.id.in_(agent_ids)))
        s.commit()


def _seed_execution(
    *,
    tag: str,
    action_type: str = "payment.refund",
    action_status: ActionState = ActionState.EXECUTING,
    exec_status: ExecutionState = ExecutionState.UNKNOWN,
    attempt_status: ExecutionAttemptStatus = ExecutionAttemptStatus.TIMEOUT,
    started_at: datetime | None = None,
    external_reference: str | None = None,
) -> tuple[Agent, ActionRequest, Execution, ExecutionAttempt]:
    now = started_at or (utc_now() - timedelta(minutes=2))
    with get_session_factory()() as s:
        agent = Agent(
            name=f"worker-test-{tag}",
            environment=AgentEnvironment.DEVELOPMENT.value,
            status=AgentStatus.ACTIVE.value,
        )
        s.add(agent)
        s.flush()
        action = ActionRequest(
            agent_id=agent.id,
            action_type=action_type,
            name="Refund test",
            requested_payload={"amount": 1000, "currency": "USD"},
            context={},
            idempotency_key=f"idem-{tag}",
            status=action_status.value,
            policy_snapshot={},
            correlation_id=f"corr_{tag}",
        )
        s.add(action)
        s.flush()
        execution = Execution(
            action_id=action.id,
            status=exec_status.value,
            idempotency_key=f"ag-exec-{tag}",
            external_reference=external_reference,
            started_at=now,
        )
        s.add(execution)
        s.flush()
        attempt = ExecutionAttempt(
            execution_id=execution.id,
            attempt_number=1,
            status=attempt_status.value,
            started_at=now,
            completed_at=None if attempt_status is ExecutionAttemptStatus.STARTED else now,
            request_metadata={"provider": "test"},
        )
        s.add(attempt)
        s.commit()
        return agent, action, execution, attempt


def _seed_approval(*, tag: str, expires_at: datetime) -> tuple[Agent, ActionRequest, Approval]:
    with get_session_factory()() as s:
        agent = Agent(
            name=f"worker-appr-{tag}",
            environment=AgentEnvironment.DEVELOPMENT.value,
            status=AgentStatus.ACTIVE.value,
        )
        s.add(agent)
        s.flush()
        action = ActionRequest(
            agent_id=agent.id,
            action_type="payment.refund",
            name="Approval test",
            requested_payload={"amount": 500},
            context={},
            idempotency_key=f"idem-appr-{tag}",
            status=ActionState.AWAITING_APPROVAL.value,
            policy_snapshot={},
            correlation_id=f"corr_appr_{tag}",
        )
        s.add(action)
        s.flush()
        approval = Approval(
            action_id=action.id,
            status=ApprovalStatus.PENDING.value,
            requested_at=expires_at - timedelta(minutes=1),
            expires_at=expires_at,
        )
        s.add(approval)
        s.commit()
        return agent, action, approval


class _FakeLookupAdapter:
    """Deterministic adapter for worker reconciliation tests (never executes side effects)."""

    name = "fake_lookup"

    def __init__(
        self,
        *,
        outcome: ReconciliationOutcome,
        external_reference: str | None = None,
        supports_lookup: bool = True,
        supports_authoritative_absence: bool = False,
    ) -> None:
        self._outcome = outcome
        self._ext_ref = external_reference
        self.execute_calls = 0
        self.reconcile_calls = 0
        self.seen_idempotency_keys: list[str] = []
        self.capabilities = AdapterCapabilities(
            supports_outcome_lookup=supports_lookup,
            supports_authoritative_absence=supports_authoritative_absence,
            supports_retry_after_absent=False,
            supports_retry_after_failed=False,
            supports_outcome_verification=False,
        )

    def supports(self, action_type: str) -> bool:
        return action_type == "payment.refund"

    def execute(self, _command):
        self.execute_calls += 1
        raise AssertionError("Worker reconciliation must NEVER call adapter.execute()!")

    def reconcile(
        self,
        *,
        idempotency_key: str,
        external_reference: str | None = None,
    ) -> ReconciliationOutcome:
        del external_reference
        self.reconcile_calls += 1
        self.seen_idempotency_keys.append(idempotency_key)
        return self._outcome


def test_dedup_skip_locked_concurrent_claim_and_stale_owner_fencing() -> None:
    tag = uuid4().hex[:8]
    repo = BackgroundJobRepository()
    job_ids: list[UUID] = []
    try:
        # 1. Deduplication prevents duplicate active jobs for the same dedup_key.
        with get_session_factory()() as s:
            j1 = repo.enqueue_idempotent(
                s,
                job_type=BackgroundJobType.STALE_EXECUTION_SCAN,
                dedup_key=f"test-dedup-{tag}-0",
            )
            j1_dup = repo.enqueue_idempotent(
                s,
                job_type=BackgroundJobType.STALE_EXECUTION_SCAN,
                dedup_key=f"test-dedup-{tag}-0",
            )
            assert j1 is not None
            assert j1_dup is None
            job_ids.append(j1)
            for idx in range(1, 6):
                jid = repo.enqueue_idempotent(
                    s,
                    job_type=BackgroundJobType.STALE_EXECUTION_SCAN,
                    dedup_key=f"test-dedup-{tag}-{idx}",
                )
                assert jid is not None
                job_ids.append(jid)
            s.commit()

        # 2. Two workers claim concurrently via SKIP LOCKED — zero duplicate claims.
        def _claim(worker_name: str):
            with get_session_factory()() as s:
                return repo.claim_due_jobs(
                    s,
                    worker_id=worker_name,
                    batch_size=4,
                    lease_duration_seconds=30.0,
                )

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_claim, f"w1-{tag}")
            f2 = pool.submit(_claim, f"w2-{tag}")
            c1, c2 = f1.result(), f2.result()

        claimed_ids_1 = {j.id for j in c1}
        claimed_ids_2 = {j.id for j in c2}
        assert claimed_ids_1.isdisjoint(claimed_ids_2)
        assert (claimed_ids_1 | claimed_ids_2) == set(job_ids)

        # 3. Simulate worker crash -> force lease expiry -> reclaim -> old owner fenced out!
        victim = c1[0]
        past_claimed = utc_now() - timedelta(seconds=15)
        past_expiry = utc_now() - timedelta(seconds=5)
        with get_session_factory()() as s:
            s.execute(
                update(BackgroundJob)
                .where(BackgroundJob.id == victim.id)
                .values(claimed_at=past_claimed, lease_expires_at=past_expiry)
            )
            s.commit()

        with get_session_factory()() as s:
            requeued, dead = repo.reclaim_expired_leases(s, limit=20)
            assert any(j.id == victim.id for j in requeued)
            assert dead == []

        with get_session_factory()() as s:
            # Stale owner tries to renew and complete after lease loss — MUST be rejected!
            assert repo.renew_lease(s, job=victim, lease_duration_seconds=30.0) is False
            assert repo.complete_job(s, job=victim) is False

        # Reclaim by new worker succeeds with bumped claim_generation and completes cleanly.
        with get_session_factory()() as s:
            reclaimed = repo.claim_due_jobs(
                s,
                worker_id=f"w3-{tag}",
                batch_size=10,
                lease_duration_seconds=30.0,
            )
            match = [j for j in reclaimed if j.id == victim.id]
            assert len(match) == 1
            assert match[0].claim_generation > victim.claim_generation
            assert repo.complete_job(s, job=match[0]) is True

        # Dead-letter exhaustion on expired lease with attempt_count == max_attempts.
        exhaust = c2[0]
        with get_session_factory()() as s:
            s.execute(
                update(BackgroundJob)
                .where(BackgroundJob.id == exhaust.id)
                .values(
                    attempt_count=exhaust.max_attempts,
                    claimed_at=past_claimed,
                    lease_expires_at=past_expiry,
                )
            )
            s.commit()
        with get_session_factory()() as s:
            _, dead = repo.reclaim_expired_leases(s, limit=20)
            assert any(j.id == exhaust.id for j in dead)
            dead_row = s.get(BackgroundJob, exhaust.id)
            assert dead_row is not None
            assert dead_row.status == BackgroundJobStatus.DEAD_LETTERED.value
            assert dead_row.last_error_code == "LEASE_EXHAUSTED"
            # Dead-lettered job is NEVER claimed again.
            assert (
                repo.claim_due_jobs(s, worker_id="w4", batch_size=10, lease_duration_seconds=30)
                == []
            )
    finally:
        _cleanup(job_ids=job_ids)


def test_stale_scan_reconciliation_safety_and_stripe_404_preserves_unknown() -> None:
    tag_stale = uuid4().hex[:8]
    tag_ambig = uuid4().hex[:8]
    tag_ok = uuid4().hex[:8]
    settings = _settings()

    a_stale, _, e_stale, _ = _seed_execution(
        tag=tag_stale,
        exec_status=ExecutionState.EXECUTING,
        attempt_status=ExecutionAttemptStatus.STARTED,
        started_at=utc_now() - timedelta(seconds=30),
    )
    a_ambig, _, e_ambig, _ = _seed_execution(
        tag=tag_ambig,
        exec_status=ExecutionState.UNKNOWN,
        attempt_status=ExecutionAttemptStatus.TIMEOUT,
        external_reference=None,
    )
    a_ok, _, e_ok, _ = _seed_execution(
        tag=tag_ok,
        exec_status=ExecutionState.UNKNOWN,
        attempt_status=ExecutionAttemptStatus.TIMEOUT,
        external_reference="re_test_known_123",
    )

    repo = BackgroundJobRepository()
    audit_repo = AuditRepository()
    metrics = WorkerMetrics()

    try:
        # 1. Stale execution scan marks stale STARTED attempt UNKNOWN without duplicate Execution.
        adapter_ok = _FakeLookupAdapter(
            outcome=ReconciliationOutcome.SUCCEEDED,
            external_reference="re_test_known_123",
        )
        registry = AdapterRegistry(adapters=(adapter_ok,))
        handlers = WorkerJobHandlers(
            settings=settings,
            job_repo=repo,
            audit_repo=audit_repo,
            adapter_registry=registry,
            stale_detector=StaleAttemptDetector(audit_repo=audit_repo, settings=settings),
            reconciliation_service=ReconciliationService(
                audit_repo=audit_repo,
                adapter_registry=registry,
                settings=settings,
            ),
            approval_service=ApprovalService(audit_repo=audit_repo),
            metrics=metrics,
        )
        proc = JobProcessor(
            settings=settings,
            session_factory=get_session_factory(),
            job_repo=repo,
            audit_repo=audit_repo,
            handlers=handlers,
            metrics=metrics,
        )

        with get_session_factory()() as s:
            scan_id = repo.enqueue_idempotent(
                s,
                job_type=BackgroundJobType.STALE_EXECUTION_SCAN,
                dedup_key=f"scan:stale:{tag_stale}",
            )
            ok_job_id = repo.enqueue_idempotent(
                s,
                job_type=BackgroundJobType.UNKNOWN_EXECUTION_RECONCILIATION,
                dedup_key=f"recon:{e_ok.id}",
                execution_id=e_ok.id,
            )
            assert scan_id is not None and ok_job_id is not None
            s.commit()

        with get_session_factory()() as s:
            claimed = repo.claim_due_jobs(
                s, worker_id="w-recon", batch_size=10, lease_duration_seconds=30.0
            )
        for job in claimed:
            assert proc.process(job) == "completed"

        with get_session_factory()() as s:
            assert s.get(Execution, e_stale.id).status == ExecutionState.UNKNOWN.value  # type: ignore[union-attr]
            assert s.get(Execution, e_ok.id).status == ExecutionState.SUCCEEDED.value  # type: ignore[union-attr]
            assert adapter_ok.execute_calls == 0
            assert adapter_ok.reconcile_calls == 1

        # 2. Ambiguous / Stripe 404 (ABSENT with supports_authoritative_absence=False) MUST stay
        #    UNKNOWN with zero retries and zero execute calls!
        adapter_404 = _FakeLookupAdapter(
            outcome=ReconciliationOutcome.ABSENT,
            supports_lookup=True,
            supports_authoritative_absence=False,
        )
        reg_404 = AdapterRegistry(adapters=(adapter_404,))
        handlers_404 = WorkerJobHandlers(
            settings=settings,
            job_repo=repo,
            audit_repo=audit_repo,
            adapter_registry=reg_404,
            stale_detector=StaleAttemptDetector(audit_repo=audit_repo, settings=settings),
            reconciliation_service=ReconciliationService(
                audit_repo=audit_repo,
                adapter_registry=reg_404,
                settings=settings,
            ),
            approval_service=ApprovalService(audit_repo=audit_repo),
            metrics=metrics,
        )
        proc_404 = JobProcessor(
            settings=settings,
            session_factory=get_session_factory(),
            job_repo=repo,
            audit_repo=audit_repo,
            handlers=handlers_404,
            metrics=metrics,
        )
        with get_session_factory()() as s:
            repo.enqueue_idempotent(
                s,
                job_type=BackgroundJobType.UNKNOWN_EXECUTION_RECONCILIATION,
                dedup_key=f"recon:{e_ambig.id}",
                execution_id=e_ambig.id,
            )
            s.commit()
        with get_session_factory()() as s:
            claimed_ambig = repo.claim_due_jobs(
                s, worker_id="w-404", batch_size=5, lease_duration_seconds=30.0
            )
        assert len(claimed_ambig) == 1
        assert proc_404.process(claimed_ambig[0]) == "completed"

        with get_session_factory()() as s:
            refreshed = s.get(Execution, e_ambig.id)
            assert refreshed is not None
            assert refreshed.status == ExecutionState.UNKNOWN.value
            assert refreshed.idempotency_key == f"ag-exec-{tag_ambig}"
            assert adapter_404.execute_calls == 0
            # Exactly one logical execution preserved.
            cnt = s.execute(
                text("SELECT count(*) FROM executions WHERE id = :eid"),
                {"eid": str(e_ambig.id)},
            ).scalar_one()
            assert cnt == 1
    finally:
        _cleanup(
            agent_ids=[a_stale.id, a_ambig.id, a_ok.id],
            dedup_prefixes=[f"scan:stale:{tag_stale}", f"recon:{e_ok.id}", f"recon:{e_ambig.id}"],
        )


def test_approval_expiration_race_and_wait_recovery_scheduling() -> None:
    tag_appr = uuid4().hex[:8]
    tag_wait_future = uuid4().hex[:8]
    tag_wait_due = uuid4().hex[:8]
    settings = _settings()

    a_appr, act_appr, appr = _seed_approval(
        tag=tag_appr,
        expires_at=utc_now() - timedelta(seconds=10),
    )
    a_wf, _, e_wf, _ = _seed_execution(tag=tag_wait_future, exec_status=ExecutionState.UNKNOWN)
    a_wd, _, e_wd, _ = _seed_execution(tag=tag_wait_due, exec_status=ExecutionState.UNKNOWN)

    future_ts = (utc_now() + timedelta(hours=1)).astimezone(UTC)
    with get_session_factory()() as s:
        d_future = RecoveryDecision(
            execution_id=e_wf.id,
            recovery_action=RecoveryAction.WAIT.value,
            reason="Wait before retry check",
            details={"next_attempt_at": future_ts.isoformat()},
            status=RecoveryDecisionStatus.APPROVED.value,
        )
        d_due = RecoveryDecision(
            execution_id=e_wd.id,
            recovery_action=RecoveryAction.WAIT.value,
            reason="Due wait check",
            details={"next_attempt_at": (utc_now() - timedelta(minutes=1)).isoformat()},
            status=RecoveryDecisionStatus.APPROVED.value,
        )
        s.add_all([d_future, d_due])
        s.commit()

    repo = BackgroundJobRepository()
    audit_repo = AuditRepository()
    metrics = WorkerMetrics()
    adapter = _FakeLookupAdapter(outcome=ReconciliationOutcome.INDETERMINATE)
    registry = AdapterRegistry(adapters=(adapter,))
    scheduler = DurableScheduler(settings=settings, job_repo=repo, adapter_registry=registry)
    handlers = WorkerJobHandlers(
        settings=settings,
        job_repo=repo,
        audit_repo=audit_repo,
        adapter_registry=registry,
        stale_detector=StaleAttemptDetector(audit_repo=audit_repo, settings=settings),
        reconciliation_service=ReconciliationService(
            audit_repo=audit_repo,
            adapter_registry=registry,
            settings=settings,
        ),
        approval_service=ApprovalService(audit_repo=audit_repo),
        metrics=metrics,
    )
    proc = JobProcessor(
        settings=settings,
        session_factory=get_session_factory(),
        job_repo=repo,
        audit_repo=audit_repo,
        handlers=handlers,
        metrics=metrics,
    )

    try:
        # 1. Approval expiration sweep races with concurrent reviewer approval
        #    -> exactly one valid terminal state.
        reviewer = AuthenticatedReviewer(reviewer_id="race-reviewer")
        appr_svc = ApprovalService(audit_repo=audit_repo)

        def _expire():
            with get_session_factory()() as s:
                return appr_svc.expire_overdue(s, limit=10)

        def _approve():
            with get_session_factory()() as s:
                try:
                    appr_svc.approve(s, approval_id=appr.id, reviewer=reviewer)
                    return "approved"
                except Exception:  # noqa: BLE001
                    return "rejected_by_expiry"

        with ThreadPoolExecutor(max_workers=2) as pool:
            fe = pool.submit(_expire)
            fa = pool.submit(_approve)
            fe.result()
            fa.result()

        with get_session_factory()() as s:
            final_appr = s.get(Approval, appr.id)
            assert final_appr is not None
            assert final_appr.status == ApprovalStatus.EXPIRED.value
            final_act = s.get(ActionRequest, act_appr.id)
            assert final_act is not None
            assert final_act.status == ActionState.ESCALATED.value

        # 2. WAIT recovery scheduling respects future timestamp & enqueues recon for due UNKNOWN
        #    without converting WAIT to RETRY or mutating decision.details!
        with get_session_factory()() as s:
            assert scheduler.enqueue_wait_recoveries(s) == 2
            s.commit()

        with get_session_factory()() as s:
            claimed = repo.claim_due_jobs(
                s, worker_id="w-wait", batch_size=10, lease_duration_seconds=30.0
            )
            # Only the due WAIT job should be claimed; future WAIT stays PENDING!
            assert len(claimed) == 1
            assert claimed[0].recovery_decision_id == d_due.id

        assert proc.process(claimed[0]) == "completed"

        with get_session_factory()() as s:
            due_dec = s.get(RecoveryDecision, d_due.id)
            assert due_dec is not None
            assert due_dec.recovery_action == RecoveryAction.WAIT.value
            assert due_dec.status == RecoveryDecisionStatus.APPROVED.value
            assert adapter.execute_calls == 0

            recon_job = s.execute(
                select(BackgroundJob).where(BackgroundJob.dedup_key == f"recon:{e_wd.id}")
            ).scalar_one_or_none()
            assert recon_job is not None
            assert recon_job.job_type == BackgroundJobType.UNKNOWN_EXECUTION_RECONCILIATION.value
    finally:
        _cleanup(
            agent_ids=[a_appr.id, a_wf.id, a_wd.id],
            dedup_prefixes=[f"wait:{d_future.id}", f"wait:{d_due.id}", f"recon:{e_wd.id}"],
        )
