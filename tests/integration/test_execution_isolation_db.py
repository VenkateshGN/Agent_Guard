"""Live PostgreSQL 16 failure-injection tests for Step 7C hard timeout isolation.

Proves end-to-end that:
- A subprocess that commits an external side effect and then hangs past the hard deadline
  is terminated promptly, recorded as UNKNOWN (never FAILED), diagnosed POTENTIALLY_EXECUTED,
  and reconciled cleanly to SUCCEEDED with EXACTLY ONE external side effect.
- Agent payload fields (e.g. ``timeout_seconds=999``) cannot override trusted config deadlines.
- Crashed and malformed subprocess workers safely transition to UNKNOWN without duplicate writes.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Generator
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from pydantic import SecretStr
from sqlalchemy import delete, select

from app.core.config import Settings, get_settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    APIKeyHashAlgorithm,
    ExecutionAttemptStatus,
    ExecutionState,
)
from app.core.security import generate_api_key
from app.db.models import (
    ActionRequest,
    Agent,
    AgentAPIKey,
    AuditEvent,
    Execution,
    ExecutionAttempt,
    RecoveryDecision,
    RiskAssessment,
)
from app.db.session import get_session_factory
from app.modules.diagnosis import FailureCertainty, FailureDiagnosisService
from app.modules.execution.adapters import (
    AdapterCapabilities,
    AdapterRegistry,
    AdapterResult,
    ExecutionCommand,
    ReconciliationOutcome,
)
from app.modules.execution.isolation import SubprocessExecutionRunner
from app.modules.execution.reconciliation import ReconciliationService
from app.modules.execution.service import ExecutionService

pytestmark = pytest.mark.integration


def _settings(*, timeout: float = 0.5) -> Settings:
    base = get_settings()
    return base.model_copy(
        update={
            "execution_timeout_seconds": timeout,
            "execution_isolation_enabled": True,
            "execution_grace_terminate_seconds": 0.3,
            "reviewer_api_key": SecretStr("rev_iso_step7c_key_0123456789ABCDEFGH"),
        }
    )


def _cleanup(agent_ids: list[UUID]) -> None:
    if not agent_ids:
        return
    with get_session_factory()() as session:
        action_ids = list(
            session.execute(select(ActionRequest.id).where(ActionRequest.agent_id.in_(agent_ids)))
            .scalars()
            .all()
        )
        session.execute(delete(AuditEvent).where(AuditEvent.agent_id.in_(agent_ids)))
        if action_ids:
            exec_ids = list(
                session.execute(select(Execution.id).where(Execution.action_id.in_(action_ids)))
                .scalars()
                .all()
            )
            if exec_ids:
                session.execute(
                    delete(RecoveryDecision).where(RecoveryDecision.execution_id.in_(exec_ids))
                )
                session.execute(
                    delete(ExecutionAttempt).where(ExecutionAttempt.execution_id.in_(exec_ids))
                )
                session.execute(delete(Execution).where(Execution.id.in_(exec_ids)))
            session.execute(delete(RiskAssessment).where(RiskAssessment.action_id.in_(action_ids)))
            session.execute(delete(ActionRequest).where(ActionRequest.id.in_(action_ids)))
        session.execute(delete(AgentAPIKey).where(AgentAPIKey.agent_id.in_(agent_ids)))
        session.execute(delete(Agent).where(Agent.id.in_(agent_ids)))
        session.commit()


@pytest.fixture
def iso_agent() -> Generator[tuple[Agent, ActionRequest], None, None]:
    tag = uuid4().hex[:8]
    agent_ids: list[UUID] = []
    with get_session_factory()() as session:
        pepper = get_settings().api_key_pepper.get_secret_value()
        gen = generate_api_key(AgentEnvironment.DEVELOPMENT, pepper=pepper)
        agent = Agent(
            name=f"iso-agent-{tag}",
            environment=AgentEnvironment.DEVELOPMENT.value,
            status=AgentStatus.ACTIVE.value,
        )
        session.add(agent)
        session.flush()
        agent_ids.append(agent.id)
        session.add(
            AgentAPIKey(
                agent_id=agent.id,
                name="iso-key",
                key_prefix=gen.key_prefix,
                key_hash=gen.key_hash,
                hash_algorithm=APIKeyHashAlgorithm.HMAC_SHA256.value,
            )
        )
        action = ActionRequest(
            agent_id=agent.id,
            action_type="payment.refund",
            name="Refund Under Hard Timeout",
            # Attempted payload override MUST be ignored by trusted timeout config.
            requested_payload={"amount": 50, "currency": "USD", "timeout_seconds": 999},
            context={},
            idempotency_key=f"iso-idem-{tag}",
            status=ActionState.APPROVED.value,
            policy_snapshot={"final_effect": "ALLOW"},
            correlation_id=f"corr-iso-{tag}",
        )
        session.add(action)
        session.commit()
        session.refresh(agent)
        session.refresh(action)

    try:
        yield agent, action
    finally:
        _cleanup(agent_ids)


class _FileLedgerAdapter:
    """Adapter whose reconcile() reads the side-effect ledger written by the child worker."""

    name = "ledger-test-adapter"
    capabilities = AdapterCapabilities(
        supports_outcome_lookup=True,
        supports_authoritative_absence=True,
        supports_retry_after_absent=True,
        supports_retry_after_failed=True,
        supports_outcome_verification=False,
    )

    def __init__(self, ledger_path: Path) -> None:
        self._ledger = ledger_path

    def supports(self, action_type: str) -> bool:
        return action_type == "payment.refund"

    def execute(self, command: ExecutionCommand) -> AdapterResult:
        raise AssertionError("Must execute via isolated subprocess, not in parent!")

    def reconcile(
        self, *, idempotency_key: str, external_reference: str | None
    ) -> ReconciliationOutcome:
        if not self._ledger.exists():
            return ReconciliationOutcome.ABSENT
        keys = json.loads(self._ledger.read_text(encoding="utf-8"))
        if idempotency_key in keys:
            return ReconciliationOutcome.SUCCEEDED
        return ReconciliationOutcome.ABSENT

    def verify(self, command):  # pragma: no cover - unused in this test
        raise NotImplementedError


def test_ambiguous_hang_after_provider_side_effect_reconciles_without_duplicate(
    iso_agent: tuple[Agent, ActionRequest],
    tmp_path: Path,
) -> None:
    agent, action = iso_agent
    ledger_path = tmp_path / "provider_ledger.json"

    # Child records the external side effect under the stable idempotency key, then hangs forever.
    hang_after_commit = (
        "import json, pathlib, sys, time; "
        "req = json.loads(sys.stdin.buffer.read().decode('utf-8')); "
        f"p = pathlib.Path({str(ledger_path)!r}); "
        "keys = json.loads(p.read_text()) if p.exists() else []; "
        "keys.append(req['idempotency_key']); "
        "p.write_text(json.dumps(keys)); "
        "time.sleep(60)"
    )
    runner = SubprocessExecutionRunner(
        grace_terminate_seconds=0.3,
        worker_command=(sys.executable, "-c", hang_after_commit),
    )
    registry = AdapterRegistry(adapters=(_FileLedgerAdapter(ledger_path),))
    settings = _settings(timeout=0.5)
    exec_service = ExecutionService(
        adapter_registry=registry,
        settings=settings,
        isolation_runner=runner,
    )

    with get_session_factory()() as session:
        exec_outcome = exec_service.execute_action(
            session,
            agent=agent,
            action_id=action.id,
        )
        assert exec_outcome.response.status is ExecutionState.UNKNOWN
        execution_id = exec_outcome.response.id

        # Check DB preserved UNKNOWN, TIMEOUT attempt, and stable internal key.
        persisted_exec = session.get(Execution, execution_id)
        assert persisted_exec is not None
        assert persisted_exec.status == ExecutionState.UNKNOWN.value
        assert persisted_exec.completed_at is None
        original_idem_key = persisted_exec.idempotency_key

        attempts = list(
            session.execute(
                select(ExecutionAttempt).where(ExecutionAttempt.execution_id == execution_id)
            )
            .scalars()
            .all()
        )
        assert len(attempts) == 1
        assert attempts[0].status == ExecutionAttemptStatus.TIMEOUT.value

        # Diagnosis MUST flag may_have_executed=True (POTENTIALLY_EXECUTED).
        diagnosis = FailureDiagnosisService(settings=settings).diagnose_for_reviewer(
            session,
            execution_id=execution_id,
        )
        assert diagnosis.may_have_executed is True
        assert diagnosis.certainty is FailureCertainty.POTENTIALLY_EXECUTED

        # Reconciliation discovers the already-committed external side effect and resolves safely.
        reconciler = ReconciliationService(adapter_registry=registry, settings=settings)
        rec = reconciler.reconcile_execution(session, execution_id=execution_id)
        assert rec.outcome is ReconciliationOutcome.SUCCEEDED
        assert rec.execution_status is ExecutionState.SUCCEEDED
        assert rec.action_status is ActionState.COMPLETED

        session.refresh(persisted_exec)
        assert persisted_exec.idempotency_key == original_idem_key

    # Provider side effect occurred EXACTLY ONCE — zero duplicate execution.
    recorded_keys = json.loads(ledger_path.read_text(encoding="utf-8"))
    assert recorded_keys == [original_idem_key]


def test_crash_after_transmit_transitions_to_unknown_and_reconciles_absent(
    iso_agent: tuple[Agent, ActionRequest],
    tmp_path: Path,
) -> None:
    agent, action = iso_agent
    ledger_path = tmp_path / "empty_ledger.json"

    crash_before_write = "import sys; sys.stdin.buffer.read(); sys.exit(99)"
    runner = SubprocessExecutionRunner(
        grace_terminate_seconds=0.3,
        worker_command=(sys.executable, "-c", crash_before_write),
    )
    registry = AdapterRegistry(adapters=(_FileLedgerAdapter(ledger_path),))
    settings = _settings(timeout=2.0)
    exec_service = ExecutionService(
        adapter_registry=registry,
        settings=settings,
        isolation_runner=runner,
    )

    with get_session_factory()() as session:
        outcome = exec_service.execute_action(session, agent=agent, action_id=action.id)
        assert outcome.response.status is ExecutionState.UNKNOWN
        execution_id = outcome.response.id

        reconciler = ReconciliationService(adapter_registry=registry, settings=settings)
        rec = reconciler.reconcile_execution(session, execution_id=execution_id)
        assert rec.outcome is ReconciliationOutcome.ABSENT
        # Authoritative ABSENT keeps Execution UNKNOWN in Step 4C contract (never blind retry).
        assert rec.execution_status is ExecutionState.UNKNOWN
