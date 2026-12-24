"""Unit tests for Step 4C stale-attempt detection and reconciliation service."""

from __future__ import annotations

from datetime import timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from pydantic import SecretStr

from app.core.config import Settings
from app.core.enums import (
    ActionState,
    ExecutionAttemptStatus,
    ExecutionState,
)
from app.core.exceptions import ConflictError
from app.db.base import utc_now
from app.db.models import ActionRequest, AuditEvent, Execution, ExecutionAttempt
from app.modules.execution.adapters import (
    AdapterCapabilities,
    AdapterRegistry,
    MockExecutionAdapter,
    ReconciliationOutcome,
)
from app.modules.execution.reconciliation import ReconciliationService
from app.modules.execution.recovery import StaleAttemptDetector


def _settings(**overrides) -> Settings:
    defaults = {
        "database_url": SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        "api_key_pepper": SecretStr("p" * 40),
        "execution_timeout_seconds": 10.0,
        "stale_attempt_grace_seconds": 30.0,
        "reconciliation_timeout_seconds": 10.0,
        "stale_reconciliation_grace_seconds": 30.0,
        "reconciliation_backoff_seconds": 30.0,
        "reconciliation_max_attempts": 2,
    }
    defaults.update(overrides)
    return Settings(_env_file=None, **defaults)


def _make_unknown_pair(
    *,
    exec_status: ExecutionState = ExecutionState.UNKNOWN,
) -> tuple[ActionRequest, Execution, ExecutionAttempt]:
    now = utc_now()
    action = ActionRequest(
        id=uuid4(),
        agent_id=uuid4(),
        action_type="payment.refund",
        name="Refund",
        requested_payload={"order_id": "ord-1", "amount": 100},
        context={},
        idempotency_key="caller-key",
        status=ActionState.EXECUTING.value,
        policy_snapshot={},
        correlation_id=f"corr-{uuid4().hex[:10]}",
        created_at=now - timedelta(minutes=10),
        updated_at=now - timedelta(minutes=10),
    )
    execution = Execution(
        id=uuid4(),
        action_id=action.id,
        status=exec_status.value,
        idempotency_key="ag_exec_internal_reconcile_key",
        started_at=now - timedelta(minutes=5),
        completed_at=None,
        verified_at=None,
        result={},
        error={},
        created_at=now - timedelta(minutes=5),
        updated_at=now - timedelta(minutes=2),
    )
    attempt = ExecutionAttempt(
        id=uuid4(),
        execution_id=execution.id,
        attempt_number=1,
        status=ExecutionAttemptStatus.UNKNOWN.value,
        started_at=now - timedelta(minutes=5),
        completed_at=now - timedelta(minutes=4),
        request_metadata={},
        response_metadata={},
        created_at=now - timedelta(minutes=5),
    )
    return action, execution, attempt


def _make_reconciler(
    *,
    action: ActionRequest,
    execution: Execution,
    adapter: MockExecutionAdapter,
    settings: Settings | None = None,
) -> tuple[ReconciliationService, MagicMock, MagicMock, MagicMock]:
    session = MagicMock()
    repo = MagicMock()
    audit_repo = MagicMock()
    repo.get_execution_action_id.return_value = action.id
    repo.lock_action_by_id_for_update.return_value = action
    repo.lock_execution_for_update.return_value = execution
    repo.get_latest_audit_event_by_type.return_value = None
    repo.count_audit_events_by_type.return_value = 0

    def _capture(_sess, **kwargs):
        ev = AuditEvent(id=uuid4(), created_at=utc_now(), **kwargs)
        if kwargs.get("event_type") == "execution.reconciliation_attempted":
            repo.get_latest_audit_event_by_type.return_value = ev
        return ev

    audit_repo.append.side_effect = _capture
    svc = ReconciliationService(
        execution_repo=repo,
        audit_repo=audit_repo,
        adapter_registry=AdapterRegistry(adapters=(adapter,)),
        settings=settings or _settings(),
    )
    return svc, session, repo, audit_repo


def test_stale_attempt_detector_marks_unknown_and_skips_completed() -> None:
    now = utc_now()
    stale_act, stale_exec, stale_att = _make_unknown_pair(exec_status=ExecutionState.EXECUTING)
    stale_att.status = ExecutionAttemptStatus.STARTED.value
    stale_att.started_at = now - timedelta(minutes=5)
    stale_att.completed_at = None

    raced_act, raced_exec, raced_att = _make_unknown_pair(exec_status=ExecutionState.SUCCEEDED)
    raced_att.status = ExecutionAttemptStatus.SUCCEEDED.value
    raced_att.completed_at = now

    session = MagicMock()
    repo = MagicMock()
    audit_repo = MagicMock()
    repo.list_stale_started_attempts.return_value = [
        (stale_act.id, stale_exec.id, stale_att.id),
        (raced_act.id, raced_exec.id, raced_att.id),
    ]
    repo.lock_action_by_id_for_update.side_effect = [stale_act, raced_act]
    repo.lock_execution_for_update.side_effect = [stale_exec, raced_exec]
    repo.lock_attempt_for_update.side_effect = [stale_att, raced_att]

    detector = StaleAttemptDetector(
        execution_repo=repo, audit_repo=audit_repo, settings=_settings()
    )
    result = detector.sweep_stale(session, limit=10)

    assert result.marked_unknown_count == 1
    assert result.execution_ids == [stale_exec.id]
    assert stale_att.status == ExecutionAttemptStatus.UNKNOWN.value
    assert stale_att.completed_at is not None
    assert stale_exec.status == ExecutionState.UNKNOWN.value
    assert stale_exec.completed_at is None
    assert stale_act.status == ActionState.EXECUTING.value
    assert raced_att.status == ExecutionAttemptStatus.SUCCEEDED.value
    session.commit.assert_called_once()
    session.rollback.assert_called_once()


@pytest.mark.parametrize(
    ("reconcile_out", "caps", "exp_exec", "exp_action", "exp_done", "exp_event"),
    [
        (
            ReconciliationOutcome.SUCCEEDED,
            AdapterCapabilities(supports_outcome_lookup=True),
            ExecutionState.SUCCEEDED,
            ActionState.COMPLETED,
            True,
            "execution.reconciled_succeeded",
        ),
        (
            ReconciliationOutcome.FAILED,
            AdapterCapabilities(supports_outcome_lookup=True),
            ExecutionState.FAILED,
            ActionState.FAILED,
            True,
            "execution.reconciled_failed",
        ),
        (
            ReconciliationOutcome.ABSENT,
            AdapterCapabilities(
                supports_outcome_lookup=True,
                supports_authoritative_absence=True,
                supports_retry_after_absent=True,
            ),
            ExecutionState.UNKNOWN,
            ActionState.EXECUTING,
            False,
            "execution.reconciliation_absent",
        ),
        (
            ReconciliationOutcome.ABSENT,
            AdapterCapabilities(
                supports_outcome_lookup=True,
                supports_authoritative_absence=True,
                supports_retry_after_absent=False,
            ),
            ExecutionState.UNKNOWN,
            ActionState.EXECUTING,
            False,
            "execution.reconciliation_absent",
        ),
        (
            # Eventual-consistency ABSENT without capability MUST downgrade to INDETERMINATE.
            ReconciliationOutcome.ABSENT,
            AdapterCapabilities(supports_outcome_lookup=True, supports_authoritative_absence=False),
            ExecutionState.UNKNOWN,
            ActionState.EXECUTING,
            False,
            "execution.reconciliation_indeterminate",
        ),
    ],
)
def test_reconciliation_mappings_and_capability_gates(
    reconcile_out: ReconciliationOutcome,
    caps: AdapterCapabilities,
    exp_exec: ExecutionState,
    exp_action: ActionState,
    exp_done: bool,
    exp_event: str,
) -> None:
    action, execution, attempt = _make_unknown_pair()
    adapter = MockExecutionAdapter(
        capabilities=caps,
        reconcile_resolver=lambda _k, _r: reconcile_out,
    )
    svc, session, _repo, audit_repo = _make_reconciler(
        action=action, execution=execution, adapter=adapter
    )

    resp = svc.reconcile_execution(session, execution_id=execution.id)

    assert resp.execution_status is exp_exec
    assert resp.action_status is exp_action
    assert (execution.completed_at is not None) is exp_done
    assert execution.verified_at is None  # Reconciliation never populates verified_at.
    assert attempt.status == ExecutionAttemptStatus.UNKNOWN.value  # Attempt stays immutable.
    assert adapter.invocation_count == 0  # Never calls execute().
    assert audit_repo.append.call_args_list[-1].kwargs["event_type"] == exp_event


def test_unsupported_lookup_escalates_without_calling_adapter() -> None:
    action, execution, _ = _make_unknown_pair()
    adapter = MockExecutionAdapter(capabilities=AdapterCapabilities())
    svc, session, _repo, audit_repo = _make_reconciler(
        action=action, execution=execution, adapter=adapter
    )

    resp = svc.reconcile_execution(session, execution_id=execution.id)

    assert resp.execution_status is ExecutionState.ESCALATED
    assert resp.action_status is ActionState.ESCALATED
    assert adapter.reconcile_count == 0
    assert audit_repo.append.call_args.kwargs["event_data"]["reason_code"] == (
        "RECONCILIATION_UNSUPPORTED"
    )


def test_zombie_reconciler_rejected_after_newer_claim() -> None:
    action, execution, _ = _make_unknown_pair()

    def _steal(_k, _r):
        repo.get_latest_audit_event_by_type.return_value = AuditEvent(
            id=uuid4(),
            event_type="execution.reconciliation_attempted",
            event_data={"claim_token": "newer_reconciler_token"},
            created_at=utc_now(),
        )
        return ReconciliationOutcome.SUCCEEDED

    adapter = MockExecutionAdapter(reconcile_resolver=_steal)
    svc, session, repo, _audit_repo = _make_reconciler(
        action=action, execution=execution, adapter=adapter
    )

    with pytest.raises(ConflictError) as exc_info:
        svc.reconcile_execution(session, execution_id=execution.id)
    assert exc_info.value.code == "STALE_RECONCILIATION_CLAIM"
    assert execution.status == ExecutionState.RECONCILING.value
    session.rollback.assert_called_once()
