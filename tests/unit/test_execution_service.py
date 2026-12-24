"""Unit tests for the Step 4B three-phase Execution Controller service and schemas."""

from __future__ import annotations

import inspect
import logging
from datetime import UTC, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from pydantic import SecretStr
from sqlalchemy.exc import IntegrityError, OperationalError

from app.core.config import Settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    ApprovalStatus,
    ExecutionAttemptStatus,
    ExecutionState,
)
from app.core.exceptions import (
    ConflictError,
    InternalServerError,
    RequestValidationError,
    ResourceNotFoundError,
)
from app.db.base import utc_now
from app.db.models import ActionRequest, Agent, Approval, Execution, ExecutionAttempt
from app.modules.execution.adapters import (
    AdapterOutcome,
    AdapterRegistry,
    AdapterResult,
    MockExecutionAdapter,
)
from app.modules.execution.router import (
    execute_action,
    get_execution,
    list_execution_attempts,
    list_executions,
)
from app.modules.execution.schemas import ExecutionAttemptResponse, ExecutionResponse
from app.modules.execution.service import ExecutionService


def _settings() -> Settings:
    return Settings(
        _env_file=None,
        database_url=SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        api_key_pepper=SecretStr("p" * 40),
    )


def _agent() -> Agent:
    return Agent(
        id=uuid4(),
        name="exec-unit-agent",
        description="Unit test agent",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=AgentStatus.ACTIVE.value,
    )


def _action(
    agent: Agent,
    *,
    action_type: str = "inventory.read",
    status: ActionState = ActionState.APPROVED,
    idem_key: str = "caller-idem-key-123",
) -> ActionRequest:
    now = utc_now()
    return ActionRequest(
        id=uuid4(),
        agent_id=agent.id,
        action_type=action_type,
        name="Read catalog",
        description="Fetch catalog item",
        requested_payload={"target": "catalog"},
        context={"request_source": "unit-test"},
        idempotency_key=idem_key,
        status=status.value,
        policy_snapshot={"final_effect": "ALLOW"},
        correlation_id=f"corr-{uuid4().hex[:12]}",
        created_at=now,
        updated_at=now,
    )


def _make_service(
    *,
    action: ActionRequest | None,
    adapter: MockExecutionAdapter | None = None,
    existing_execution: Execution | None = None,
    latest_approval: Approval | None = None,
) -> tuple[ExecutionService, MagicMock, MagicMock, MagicMock, MockExecutionAdapter]:
    session = MagicMock()
    repo = MagicMock()
    audit_repo = MagicMock()
    mock_adapter = adapter or MockExecutionAdapter()
    registry = AdapterRegistry(adapters=(mock_adapter,))

    stored: dict[str, object] = {}

    def _add_exec_attempt(
        _sess, *, execution: Execution, attempt: ExecutionAttempt, action: ActionRequest
    ):
        now = utc_now()
        execution.created_at = now
        execution.updated_at = now
        attempt.created_at = now
        stored["execution"] = execution
        stored["attempt"] = attempt
        stored["action"] = action

    repo.lock_action_for_update.return_value = action
    repo.get_action_for_agent.return_value = action
    repo.get_execution_by_action_for_agent.return_value = existing_execution
    repo.lock_latest_approval_for_update.return_value = latest_approval
    repo.add_execution_and_attempt.side_effect = _add_exec_attempt
    repo.lock_execution_for_update.side_effect = lambda *_a, **_k: stored.get("execution")
    repo.lock_attempt_for_update.side_effect = lambda *_a, **_k: stored.get("attempt")

    svc = ExecutionService(
        execution_repo=repo,
        audit_repo=audit_repo,
        adapter_registry=registry,
        settings=_settings(),
    )
    svc._test_stored = stored  # type: ignore[attr-defined]
    return svc, session, repo, audit_repo, mock_adapter


def test_router_handlers_are_synchronous_def() -> None:
    for fn in (execute_action, get_execution, list_execution_attempts, list_executions):
        assert not inspect.iscoroutinefunction(fn)


def test_public_schemas_exclude_internal_idempotency_key_and_payloads() -> None:
    forbidden = {
        "idempotency_key",
        "requested_payload",
        "context",
        "policy_snapshot",
        "rules",
        "api_key",
    }
    assert forbidden.isdisjoint(ExecutionResponse.model_fields)
    assert forbidden.isdisjoint(ExecutionAttemptResponse.model_fields)


def test_phase1_commits_before_adapter_and_hides_internal_idempotency_key(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    agent = _agent()
    action = _action(agent, idem_key="caller-idem-DO-NOT-COPY")
    events: list[str] = []
    seen_keys: list[str] = []

    def _resolver(cmd):
        events.append("adapter_execute")
        seen_keys.append(cmd.idempotency_key)
        return AdapterResult(
            outcome=AdapterOutcome.SUCCEEDED,
            external_reference="mock_ext_123",
            result_summary={"status": "completed"},
            response_metadata={"mock": True},
        )

    adapter = MockExecutionAdapter(outcome_resolver=_resolver)
    svc, session, _repo, audit_repo, _ = _make_service(action=action, adapter=adapter)
    session.commit.side_effect = lambda: events.append("commit")

    outcome = svc.execute_action(session, agent=agent, action_id=action.id)

    # Strict 3-phase ordering: Phase 1 commit -> adapter outside TX -> Phase 3 commit.
    assert events == ["commit", "adapter_execute", "commit"]
    assert len(seen_keys) == 1
    internal_key = seen_keys[0]
    assert internal_key.startswith("ag_exec_")
    assert internal_key != action.idempotency_key

    assert outcome.is_replay is False
    assert outcome.response.status is ExecutionState.SUCCEEDED
    assert outcome.response.completed_at is not None and outcome.response.completed_at.tzinfo == UTC
    assert outcome.response.verified_at is None
    assert action.status == ActionState.COMPLETED.value

    attempt = svc._test_stored["attempt"]  # type: ignore[attr-defined]
    assert attempt.status == ExecutionAttemptStatus.SUCCEEDED.value
    assert attempt.completed_at is not None and attempt.completed_at.tzinfo == UTC

    # Internal idempotency key never leaks anywhere.
    assert internal_key not in outcome.response.model_dump_json()
    assert internal_key not in caplog.text
    for c in audit_repo.append.call_args_list:
        assert internal_key not in str(c.kwargs)


@pytest.mark.parametrize(
    ("adapter_result", "exp_attempt", "exp_exec", "exp_action", "exec_done_set", "exp_event"),
    [
        (
            AdapterResult(
                outcome=AdapterOutcome.FAILED,
                error_type="InsufficientFunds",
                error_message="Declined prior to settlement.",
                retryable=True,
            ),
            ExecutionAttemptStatus.FAILED,
            ExecutionState.FAILED,
            ActionState.FAILED,
            True,
            "execution.failed",
        ),
        (
            AdapterResult(
                outcome=AdapterOutcome.TIMEOUT,
                error_type="TimeoutError",
                error_message="Read timed out.",
                retryable=True,
            ),
            ExecutionAttemptStatus.TIMEOUT,
            ExecutionState.UNKNOWN,
            ActionState.EXECUTING,
            False,
            "execution.outcome_unknown",
        ),
        (
            AdapterResult(
                outcome=AdapterOutcome.UNKNOWN,
                error_type="BadGateway",
                error_message="HTTP 502 from provider.",
                retryable=True,
            ),
            ExecutionAttemptStatus.UNKNOWN,
            ExecutionState.UNKNOWN,
            ActionState.EXECUTING,
            False,
            "execution.outcome_unknown",
        ),
    ],
)
def test_failed_timeout_unknown_outcomes_and_timestamps(
    adapter_result: AdapterResult,
    exp_attempt: ExecutionAttemptStatus,
    exp_exec: ExecutionState,
    exp_action: ActionState,
    exec_done_set: bool,
    exp_event: str,
) -> None:
    agent = _agent()
    action = _action(agent, action_type="payment.refund")
    adapter = MockExecutionAdapter(outcome_resolver=lambda _cmd: adapter_result)
    svc, session, _repo, audit_repo, _ = _make_service(action=action, adapter=adapter)

    outcome = svc.execute_action(session, agent=agent, action_id=action.id)

    attempt = svc._test_stored["attempt"]  # type: ignore[attr-defined]
    assert adapter.invocation_count == 1  # retryable=True never triggers automatic retry!
    assert attempt.status == exp_attempt.value
    assert attempt.completed_at is not None  # ALWAYS set when attempt finishes.
    assert outcome.response.status is exp_exec
    assert (outcome.response.completed_at is not None) is exec_done_set
    assert outcome.response.verified_at is None
    assert action.status == exp_action.value
    assert audit_repo.append.call_args_list[-1].kwargs["event_type"] == exp_event


def test_unexpected_adapter_exception_maps_to_unknown_without_leaking_error() -> None:
    agent = _agent()
    action = _action(agent)

    def _explode(_cmd):
        raise RuntimeError("RAW_PROVIDER_TOKEN_LEAK")

    adapter = MockExecutionAdapter(outcome_resolver=_explode)
    svc, session, _repo, audit_repo, _ = _make_service(action=action, adapter=adapter)

    outcome = svc.execute_action(session, agent=agent, action_id=action.id)

    attempt = svc._test_stored["attempt"]  # type: ignore[attr-defined]
    assert outcome.response.status is ExecutionState.UNKNOWN
    assert outcome.response.completed_at is None
    assert attempt.status == ExecutionAttemptStatus.UNKNOWN.value
    assert attempt.completed_at is not None
    assert action.status == ActionState.EXECUTING.value
    assert "RAW_PROVIDER_TOKEN_LEAK" not in outcome.response.model_dump_json()
    assert audit_repo.append.call_args_list[-1].kwargs["event_type"] == "execution.outcome_unknown"


@pytest.mark.parametrize(
    "bad_state",
    [
        ActionState.RECEIVED,
        ActionState.VALIDATING,
        ActionState.REJECTED,
        ActionState.AWAITING_APPROVAL,
        ActionState.ESCALATED,
    ],
)
def test_unapproved_action_states_rejected_with_409(bad_state: ActionState) -> None:
    agent = _agent()
    action = _action(agent, status=bad_state)
    svc, session, _repo, audit_repo, adapter = _make_service(action=action)

    with pytest.raises(ConflictError) as exc_info:
        svc.execute_action(session, agent=agent, action_id=action.id)

    assert exc_info.value.status_code == 409
    assert exc_info.value.code == "ACTION_NOT_APPROVED"
    assert adapter.invocation_count == 0
    audit_repo.append.assert_not_called()
    session.commit.assert_not_called()


def test_non_approved_latest_approval_blocks_execution() -> None:
    agent = _agent()
    action = _action(agent, status=ActionState.APPROVED)
    stale_approval = Approval(
        id=uuid4(),
        action_id=action.id,
        status=ApprovalStatus.PENDING.value,
        requested_at=utc_now() - timedelta(minutes=5),
    )
    svc, session, _repo, _audit_repo, adapter = _make_service(
        action=action,
        latest_approval=stale_approval,
    )

    with pytest.raises(ConflictError) as exc_info:
        svc.execute_action(session, agent=agent, action_id=action.id)

    assert exc_info.value.code == "ACTION_NOT_APPROVED"
    assert adapter.invocation_count == 0


def test_unregistered_action_type_rejected_with_422_before_mutating_state() -> None:
    agent = _agent()
    action = _action(agent, action_type="erp.unregistered_op")
    svc, session, _repo, audit_repo, adapter = _make_service(action=action)

    with pytest.raises(RequestValidationError) as exc_info:
        svc.execute_action(session, agent=agent, action_id=action.id)

    assert exc_info.value.status_code == 422
    assert exc_info.value.code == "UNSUPPORTED_ACTION_TYPE"
    assert action.status == ActionState.APPROVED.value
    assert adapter.invocation_count == 0
    audit_repo.append.assert_not_called()
    session.commit.assert_not_called()


def test_existing_execution_replays_without_calling_adapter() -> None:
    agent = _agent()
    action = _action(agent, status=ActionState.COMPLETED)
    now = utc_now()
    existing = Execution(
        id=uuid4(),
        action_id=action.id,
        status=ExecutionState.SUCCEEDED.value,
        idempotency_key="ag_exec_existing_secret",
        started_at=now,
        completed_at=now,
        result={"status": "completed"},
        error={},
        created_at=now,
        updated_at=now,
    )
    svc, session, _repo, audit_repo, adapter = _make_service(
        action=action,
        existing_execution=existing,
    )

    outcome = svc.execute_action(session, agent=agent, action_id=action.id)

    assert outcome.is_replay is True
    assert outcome.response.idempotent_replay is True
    assert outcome.response.id == existing.id
    assert adapter.invocation_count == 0
    assert "ag_exec_existing_secret" not in outcome.response.model_dump_json()
    audit_repo.append.assert_not_called()
    session.commit.assert_not_called()


def test_phase1_audit_failure_rolls_back_and_never_calls_adapter() -> None:
    agent = _agent()
    action = _action(agent)
    svc, session, _repo, audit_repo, adapter = _make_service(action=action)
    audit_repo.append.side_effect = OperationalError("INSERT", {}, Exception("audit down"))

    with pytest.raises(InternalServerError):
        svc.execute_action(session, agent=agent, action_id=action.id)

    session.rollback.assert_called_once()
    session.commit.assert_not_called()
    assert adapter.invocation_count == 0


def test_phase1_unique_action_conflict_replays_existing_execution() -> None:
    agent = _agent()
    action = _action(agent)
    now = utc_now()
    replayed = Execution(
        id=uuid4(),
        action_id=action.id,
        status=ExecutionState.EXECUTING.value,
        idempotency_key="ag_exec_race_winner",
        started_at=now,
        result={},
        error={},
        created_at=now,
        updated_at=now,
    )
    svc, session, repo, _audit_repo, adapter = _make_service(action=action)
    repo.add_execution_and_attempt.side_effect = IntegrityError(
        "INSERT INTO executions ...", {}, Exception("uq_executions_action_id")
    )
    repo.get_execution_by_action_for_agent.side_effect = [None, replayed]

    outcome = svc.execute_action(session, agent=agent, action_id=action.id)

    session.rollback.assert_called_once()
    assert outcome.is_replay is True
    assert outcome.response.id == replayed.id
    assert adapter.invocation_count == 0


def test_cross_agent_access_raises_404() -> None:
    agent = _agent()
    svc, session, _repo, _audit_repo, _adapter = _make_service(action=None)
    missing_id = uuid4()

    with pytest.raises(ResourceNotFoundError):
        svc.execute_action(session, agent=agent, action_id=missing_id)
    with pytest.raises(ResourceNotFoundError):
        svc.get_execution(session, agent=agent, action_id=missing_id)
    with pytest.raises(ResourceNotFoundError):
        svc.list_attempts(session, agent=agent, action_id=missing_id)
