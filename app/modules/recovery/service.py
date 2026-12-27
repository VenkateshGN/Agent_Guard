"""RecoveryDecisionService managing decision lifecycle & controlled execution (Step 5E).

Strict invariants:
- Canonical lock order: ActionRequest -> Approval -> Execution -> Attempt -> RecoveryDecision.
- ``RecoveryDecision.details``, ``reason``, ``recovery_action``, ``execution_id``, and
  ``execution_attempt_id`` are immutable after insertion.
- Only ``status``, ``decided_by``, ``decided_at``, and ``updated_at`` mutate post-insert.
- External adapter calls run strictly OUTSIDE database transactions.
- ``RETRY`` keeps ``RecoveryDecision.status == APPROVED`` during Phase 1, Phase 2, crash, and
  ``TIMEOUT``/``UNKNOWN`` outcomes; moves to ``EXECUTED`` only on definitive ``SUCCEEDED``/
  ``FAILED``.
- ``RECONCILE`` delegates strictly to Week 4 ``ReconciliationService`` and marks ``EXECUTED``
  once the reconciliation cycle completes as an operation (even if business outcome is FAILED).
- Never exposes internal ``executions.idempotency_key``, payloads, credentials, or claim tokens.
"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.enums import (
    ActionState,
    AgentStatus,
    AuditActorType,
    ExecutionAttemptStatus,
    ExecutionState,
    RecoveryAction,
    RecoveryDecisionStatus,
)
from app.core.exceptions import (
    AuthorizationError,
    ConflictError,
    InternalServerError,
    ResourceNotFoundError,
)
from app.core.logging import get_logger
from app.db.base import utc_now
from app.db.models.action_request import ActionRequest
from app.db.models.agent import Agent
from app.db.models.execution import Execution
from app.db.models.execution_attempt import ExecutionAttempt
from app.db.models.recovery_decision import RecoveryDecision
from app.modules.approvals.dependencies import AuthenticatedReviewer
from app.modules.audit.repository import AuditRepository
from app.modules.diagnosis.service import FailureDiagnosisService
from app.modules.execution.adapters import (
    DEFAULT_ADAPTER_REGISTRY,
    AdapterOutcome,
    AdapterRegistry,
    AdapterResult,
    ExecutionCommand,
)
from app.modules.execution.adapters.registry import build_adapter_env
from app.modules.execution.isolation.runner import SubprocessExecutionRunner
from app.modules.execution.outcomes import map_adapter_result, unknown_result_for_exception
from app.modules.execution.reconciliation import ReconciliationService
from app.modules.execution.service import _build_error_payload
from app.modules.recovery.policy_evaluator import RecoveryPolicyEvaluator
from app.modules.recovery.repository import RecoveryDecisionRepository
from app.modules.recovery.schemas import (
    PolicyAuthorizationStatus,
    RecoveryDecisionListResponse,
    RecoveryDecisionResponse,
    RecoveryEligibility,
    RecoveryExecutionResponse,
)
from app.modules.recovery.snapshots import (
    build_eligibility_snapshot,
    parse_iso_utc,
    select_proposed_recovery_action,
    validate_eligibility_snapshot,
)
from app.modules.recovery.strategies import validate_policy_snapshot

logger = get_logger(__name__)

_RECOVERY_ACTOR_ID = "recovery-engine"
_ACTIVE_UNIQUE_CONSTRAINT = "uq_recovery_decisions_one_active_per_execution"
_TERMINAL_STATUSES = frozenset(
    {
        RecoveryDecisionStatus.EXECUTED.value,
        RecoveryDecisionStatus.DENIED.value,
        RecoveryDecisionStatus.CANCELLED.value,
    }
)


def _is_active_decision_conflict(exc: IntegrityError) -> bool:
    diag = getattr(exc.orig, "diag", None)
    constraint = getattr(diag, "constraint_name", None)
    if constraint == _ACTIVE_UNIQUE_CONSTRAINT:
        return True
    return _ACTIVE_UNIQUE_CONSTRAINT in str(exc.orig)


def _build_decision_response(
    decision: RecoveryDecision,
    *,
    action_id: UUID,
) -> RecoveryDecisionResponse:
    """Build sanitized DTO omitting full ``details`` snapshot and any sensitive metadata."""
    details = decision.details if isinstance(decision.details, dict) else {}
    raw_codes = details.get("eligibility_reason_codes")
    reason_codes = (
        [c for c in raw_codes if isinstance(c, str)] if isinstance(raw_codes, list) else []
    )
    earliest_retry = parse_iso_utc(details.get("earliest_retry_at"))
    return RecoveryDecisionResponse(
        id=decision.id,
        execution_id=decision.execution_id,
        action_id=action_id,
        execution_attempt_id=decision.execution_attempt_id,
        recovery_action=RecoveryAction(decision.recovery_action),
        status=RecoveryDecisionStatus(decision.status),
        reason=decision.reason,
        decided_by=decision.decided_by,
        decided_at=decision.decided_at,
        reason_codes=reason_codes,
        earliest_retry_at=earliest_retry,
        created_at=decision.created_at,
        updated_at=decision.updated_at,
    )


def _decision_reason_text(
    *,
    recovery_action: RecoveryAction,
    eligibility: RecoveryEligibility,
    category: str,
    certainty: str,
) -> str:
    return (
        f"Proposed {recovery_action.value} ({eligibility.value}) "
        f"based on diagnosis {category}/{certainty}."
    )


def _safe_audit_data(
    *,
    decision: RecoveryDecision,
    action_id: UUID,
    reason_codes: list[str],
    previous_status: str | None = None,
    extra: dict[str, str | int | None] | None = None,
) -> dict[str, object]:
    data: dict[str, object] = {
        "decision_id": str(decision.id),
        "execution_id": str(decision.execution_id),
        "action_id": str(action_id),
        "recovery_action": decision.recovery_action,
        "new_status": decision.status,
        "reason_codes": list(reason_codes),
    }
    if previous_status is not None:
        data["previous_status"] = previous_status
    if extra:
        data.update(extra)
    return data


class RecoveryDecisionService:
    """Orchestrates RecoveryDecision creation, approval, cancellation, and controlled execution."""

    def __init__(
        self,
        *,
        repository: RecoveryDecisionRepository | None = None,
        audit_repo: AuditRepository | None = None,
        diagnosis_service: FailureDiagnosisService | None = None,
        policy_evaluator: RecoveryPolicyEvaluator | None = None,
        reconciliation_service: ReconciliationService | None = None,
        adapter_registry: AdapterRegistry | None = None,
        settings: Settings | None = None,
        isolation_runner: SubprocessExecutionRunner | None = None,
    ) -> None:
        self._repo = repository or RecoveryDecisionRepository()
        self._audit_repo = audit_repo or AuditRepository()
        self._settings = settings
        self._isolation_runner = isolation_runner
        self._registry = adapter_registry or DEFAULT_ADAPTER_REGISTRY
        self._diagnosis = diagnosis_service or FailureDiagnosisService(settings=settings)
        self._evaluator = policy_evaluator or RecoveryPolicyEvaluator(
            diagnosis_service=self._diagnosis,
            adapter_registry=self._registry,
            settings=settings,
        )
        self._reconciliation = reconciliation_service or ReconciliationService(
            audit_repo=self._audit_repo,
            adapter_registry=self._registry,
            settings=settings,
        )

    def _get_settings(self) -> Settings:
        return self._settings if self._settings is not None else get_settings()

    def get_decision_recovery_action(
        self,
        session: Session,
        *,
        decision_id: UUID,
    ) -> str | None:
        """Return a RecoveryDecision's immutable recovery_action without acquiring row locks."""
        return self._repo.get_decision_recovery_action(session, decision_id=decision_id)

    # ------------------------------------------------------------------
    # 1. Decision creation (never executes recovery or mutates execution)
    # ------------------------------------------------------------------

    def create_decision(
        self,
        session: Session,
        *,
        agent: Agent,
        execution_id: UUID,
        requested_action: RecoveryAction | None = None,
    ) -> RecoveryDecisionResponse:
        """Create a PENDING, auto-APPROVED, or terminal NO_ACTION RecoveryDecision."""
        if agent.status != AgentStatus.ACTIVE.value:
            raise AuthorizationError("Agent is not active.")

        settings = self._get_settings()
        action_id = self._repo.get_execution_action_id(session, execution_id=execution_id)
        if action_id is None:
            raise ResourceNotFoundError("Execution was not found.", code="EXECUTION_NOT_FOUND")

        # Canonical lock order: ActionRequest -> Execution -> ExecutionAttempt.
        action = self._repo.lock_action_for_update(session, action_id=action_id, agent_id=agent.id)
        if action is None:
            raise ResourceNotFoundError("Execution was not found.", code="EXECUTION_NOT_FOUND")

        execution = self._repo.lock_execution_for_update(
            session,
            execution_id=execution_id,
            action_id=action.id,
        )
        if execution is None:
            raise ResourceNotFoundError("Execution was not found.", code="EXECUTION_NOT_FOUND")

        attempts = self._repo.lock_attempts_for_update(session, execution_id=execution.id)
        basis_attempt = attempts[-1] if attempts else None
        audit_events = self._repo.list_audit_events_for_execution(
            session,
            execution_id=execution.id,
        )
        latest_risk = self._repo.get_latest_risk_assessment(session, action_id=action.id)
        diagnosis = self._diagnosis.diagnose_for_agent(
            session,
            agent=agent,
            execution_id=execution.id,
        )
        adapter = self._registry.get(action.action_type)
        capabilities = adapter.capabilities if adapter is not None else None

        proposed = (
            requested_action
            if requested_action is not None
            else select_proposed_recovery_action(
                execution=execution,
                attempts=attempts,
                audit_events=audit_events,
                diagnosis=diagnosis,
                capabilities=capabilities,
                max_retry_attempts=settings.recovery_max_retry_attempts,
            )
        )

        now = utc_now()
        elig = self._evaluator.evaluate(
            recovery_action=proposed,
            agent=agent,
            action=action,
            execution=execution,
            attempts=attempts,
            audit_events=audit_events,
            risk_assessment=latest_risk,
            diagnosis=diagnosis,
            adapter_capabilities=capabilities,
            max_retry_attempts=settings.recovery_max_retry_attempts,
            evaluated_at=now,
        )
        reason_codes = [r.code for r in elig.reasons]

        if elig.eligibility is RecoveryEligibility.INELIGIBLE:
            session.rollback()
            raise ConflictError(
                "Proposed recovery strategy is not eligible.",
                code="RECOVERY_STRATEGY_INELIGIBLE",
                details={"reason_codes": reason_codes},
            )

        snapshot = build_eligibility_snapshot(
            recovery_action=proposed,
            execution=execution,
            basis_attempt=basis_attempt,
            attempt_count=len(attempts),
            max_total_attempts=settings.recovery_max_retry_attempts,
            backoff_seconds=settings.recovery_retry_backoff_seconds,
            diagnosis=diagnosis,
            eligibility_result=elig,
            capabilities=capabilities,
            created_at=now,
        )

        if elig.eligibility is RecoveryEligibility.AUTO_APPROVE_ELIGIBLE:
            if proposed is RecoveryAction.NO_ACTION:
                initial_status = RecoveryDecisionStatus.EXECUTED
            else:
                initial_status = RecoveryDecisionStatus.APPROVED
            decided_by: str | None = _RECOVERY_ACTOR_ID
            decided_at: datetime | None = now
        else:
            initial_status = RecoveryDecisionStatus.PENDING
            decided_by = None
            decided_at = None

        decision = RecoveryDecision(
            id=uuid4(),
            execution_id=execution.id,
            execution_attempt_id=basis_attempt.id if basis_attempt is not None else None,
            recovery_action=proposed.value,
            reason=_decision_reason_text(
                recovery_action=proposed,
                eligibility=elig.eligibility,
                category=diagnosis.category.value,
                certainty=diagnosis.certainty.value,
            ),
            details=snapshot,
            status=initial_status.value,
            decided_by=decided_by,
            decided_at=decided_at,
            created_at=now,
            updated_at=now,
        )

        try:
            self._repo.add_decision(session, decision)
            self._audit_repo.append(
                session,
                event_type="recovery.decision_created",
                actor_type=AuditActorType.RECOVERY_ENGINE,
                actor_id=_RECOVERY_ACTOR_ID,
                action_id=action.id,
                execution_id=execution.id,
                agent_id=agent.id,
                description="Recovery decision recorded.",
                event_data=_safe_audit_data(
                    decision=decision,
                    action_id=action.id,
                    reason_codes=reason_codes,
                ),
                correlation_id=action.correlation_id,
            )
            if initial_status is RecoveryDecisionStatus.APPROVED:
                self._audit_repo.append(
                    session,
                    event_type="recovery.decision_auto_approved",
                    actor_type=AuditActorType.RECOVERY_ENGINE,
                    actor_id=_RECOVERY_ACTOR_ID,
                    action_id=action.id,
                    execution_id=execution.id,
                    agent_id=agent.id,
                    description="Recovery decision automatically approved.",
                    event_data=_safe_audit_data(
                        decision=decision,
                        action_id=action.id,
                        reason_codes=reason_codes,
                        previous_status=RecoveryDecisionStatus.PENDING.value,
                    ),
                    correlation_id=action.correlation_id,
                )
            elif initial_status is RecoveryDecisionStatus.EXECUTED:
                self._audit_repo.append(
                    session,
                    event_type="recovery.decision_executed",
                    actor_type=AuditActorType.RECOVERY_ENGINE,
                    actor_id=_RECOVERY_ACTOR_ID,
                    action_id=action.id,
                    execution_id=execution.id,
                    agent_id=agent.id,
                    description="NO_ACTION recovery decision completed with no execution.",
                    event_data=_safe_audit_data(
                        decision=decision,
                        action_id=action.id,
                        reason_codes=reason_codes,
                    ),
                    correlation_id=action.correlation_id,
                )
            if proposed is RecoveryAction.ESCALATE:
                self._audit_repo.append(
                    session,
                    event_type="recovery.decision_escalated",
                    actor_type=AuditActorType.RECOVERY_ENGINE,
                    actor_id=_RECOVERY_ACTOR_ID,
                    action_id=action.id,
                    execution_id=execution.id,
                    agent_id=agent.id,
                    description="Recovery decision escalated for operator intervention.",
                    event_data=_safe_audit_data(
                        decision=decision,
                        action_id=action.id,
                        reason_codes=reason_codes,
                    ),
                    correlation_id=action.correlation_id,
                )
            session.commit()
        except IntegrityError as exc:
            session.rollback()
            if _is_active_decision_conflict(exc):
                raise ConflictError(
                    "An active recovery decision already exists for this execution.",
                    code="ACTIVE_RECOVERY_DECISION_EXISTS",
                ) from exc
            logger.error(
                "Integrity error creating recovery decision",
                extra={"execution_id": str(execution_id), "action_id": str(action_id)},
            )
            raise InternalServerError() from exc
        except SQLAlchemyError as exc:
            session.rollback()
            logger.error(
                "Database error creating recovery decision: %s",
                exc.__class__.__name__,
                extra={"execution_id": str(execution_id), "action_id": str(action_id)},
            )
            raise InternalServerError() from exc

        return _build_decision_response(decision, action_id=action.id)

    # ------------------------------------------------------------------
    # 2. Read operations (strictly agent-scoped or reviewer-scoped)
    # ------------------------------------------------------------------

    def get_decision_for_agent(
        self,
        session: Session,
        *,
        agent: Agent,
        decision_id: UUID,
    ) -> RecoveryDecisionResponse:
        row = self._repo.get_decision_for_agent(session, decision_id=decision_id, agent_id=agent.id)
        if row is None:
            raise ResourceNotFoundError(
                "Recovery decision was not found.",
                code="RECOVERY_DECISION_NOT_FOUND",
            )
        decision, _, action = row
        return _build_decision_response(decision, action_id=action.id)

    def get_decision_for_reviewer(
        self,
        session: Session,
        *,
        decision_id: UUID,
    ) -> RecoveryDecisionResponse:
        row = self._repo.get_decision_for_reviewer(session, decision_id=decision_id)
        if row is None:
            raise ResourceNotFoundError(
                "Recovery decision was not found.",
                code="RECOVERY_DECISION_NOT_FOUND",
            )
        decision, _, action = row
        return _build_decision_response(decision, action_id=action.id)

    def list_decisions_for_agent(
        self,
        session: Session,
        *,
        agent: Agent,
        execution_id: UUID,
    ) -> RecoveryDecisionListResponse:
        loaded = self._repo.list_decisions_for_execution(
            session,
            execution_id=execution_id,
            agent_id=agent.id,
        )
        if loaded is None:
            raise ResourceNotFoundError("Execution was not found.", code="EXECUTION_NOT_FOUND")
        execution, action, decisions = loaded
        return RecoveryDecisionListResponse(
            execution_id=execution.id,
            action_id=action.id,
            items=[_build_decision_response(d, action_id=action.id) for d in decisions],
        )

    def list_decisions_for_reviewer(
        self,
        session: Session,
        *,
        execution_id: UUID,
    ) -> RecoveryDecisionListResponse:
        loaded = self._repo.list_decisions_for_execution(session, execution_id=execution_id)
        if loaded is None:
            raise ResourceNotFoundError("Execution was not found.", code="EXECUTION_NOT_FOUND")
        execution, action, decisions = loaded
        return RecoveryDecisionListResponse(
            execution_id=execution.id,
            action_id=action.id,
            items=[_build_decision_response(d, action_id=action.id) for d in decisions],
        )

    # ------------------------------------------------------------------
    # 3. Reviewer lifecycle transitions (never modify immutable details)
    # ------------------------------------------------------------------

    def _lock_decision_bundle(
        self,
        session: Session,
        *,
        decision_id: UUID,
    ) -> tuple[ActionRequest, Execution, RecoveryDecision]:
        parents = self._repo.get_decision_parent_ids(session, decision_id=decision_id)
        if parents is None:
            raise ResourceNotFoundError(
                "Recovery decision was not found.",
                code="RECOVERY_DECISION_NOT_FOUND",
            )
        action_id, execution_id = parents
        action = self._repo.lock_action_for_update(session, action_id=action_id)
        if action is None:
            raise ResourceNotFoundError(
                "Recovery decision was not found.",
                code="RECOVERY_DECISION_NOT_FOUND",
            )
        execution = self._repo.lock_execution_for_update(
            session,
            execution_id=execution_id,
            action_id=action.id,
        )
        if execution is None:
            raise ResourceNotFoundError(
                "Recovery decision was not found.",
                code="RECOVERY_DECISION_NOT_FOUND",
            )
        decision = self._repo.lock_decision_for_update(
            session,
            decision_id=decision_id,
            execution_id=execution.id,
        )
        if decision is None:
            raise ResourceNotFoundError(
                "Recovery decision was not found.",
                code="RECOVERY_DECISION_NOT_FOUND",
            )
        return action, execution, decision

    def approve_decision(
        self,
        session: Session,
        *,
        reviewer: AuthenticatedReviewer,
        decision_id: UUID,
    ) -> RecoveryDecisionResponse:
        """Approve a PENDING recovery decision after re-validating policy DENY fail-closed."""
        action, execution, decision = self._lock_decision_bundle(session, decision_id=decision_id)
        if decision.status != RecoveryDecisionStatus.PENDING.value:
            session.rollback()
            raise ConflictError(
                "Only PENDING recovery decisions can be approved.",
                code="INVALID_RECOVERY_DECISION_TRANSITION",
            )

        # Defense-in-depth: human approval can NEVER override policy DENY or invalid snapshot.
        policy_check = validate_policy_snapshot(action.policy_snapshot)
        if policy_check.status in (
            PolicyAuthorizationStatus.DENY,
            PolicyAuthorizationStatus.INVALID,
        ):
            session.rollback()
            raise ConflictError(
                "Policy prohibits approving this recovery decision.",
                code=policy_check.reason_code,
            )

        now = max(utc_now(), decision.created_at)
        previous_status = decision.status
        decision.status = RecoveryDecisionStatus.APPROVED.value
        decision.decided_by = reviewer.reviewer_id
        decision.decided_at = now
        decision.updated_at = now

        try:
            self._repo.save_decision(session, decision)
            self._audit_repo.append(
                session,
                event_type="recovery.decision_approved",
                actor_type=AuditActorType.HUMAN,
                actor_id=reviewer.reviewer_id,
                action_id=action.id,
                execution_id=execution.id,
                agent_id=action.agent_id,
                description="Recovery decision approved by reviewer.",
                event_data=_safe_audit_data(
                    decision=decision,
                    action_id=action.id,
                    reason_codes=["REVIEWER_APPROVED"],
                    previous_status=previous_status,
                ),
                correlation_id=action.correlation_id,
            )
            session.commit()
        except SQLAlchemyError as exc:
            session.rollback()
            logger.error(
                "Database error approving recovery decision: %s",
                exc.__class__.__name__,
                extra={"decision_id": str(decision_id)},
            )
            raise InternalServerError() from exc
        return _build_decision_response(decision, action_id=action.id)

    def deny_decision(
        self,
        session: Session,
        *,
        reviewer: AuthenticatedReviewer,
        decision_id: UUID,
    ) -> RecoveryDecisionResponse:
        """Deny a PENDING recovery decision (terminal)."""
        action, execution, decision = self._lock_decision_bundle(session, decision_id=decision_id)
        if decision.status != RecoveryDecisionStatus.PENDING.value:
            session.rollback()
            raise ConflictError(
                "Only PENDING recovery decisions can be denied.",
                code="INVALID_RECOVERY_DECISION_TRANSITION",
            )

        now = max(utc_now(), decision.created_at)
        previous_status = decision.status
        decision.status = RecoveryDecisionStatus.DENIED.value
        decision.decided_by = reviewer.reviewer_id
        decision.decided_at = now
        decision.updated_at = now

        try:
            self._repo.save_decision(session, decision)
            self._audit_repo.append(
                session,
                event_type="recovery.decision_denied",
                actor_type=AuditActorType.HUMAN,
                actor_id=reviewer.reviewer_id,
                action_id=action.id,
                execution_id=execution.id,
                agent_id=action.agent_id,
                description="Recovery decision denied by reviewer.",
                event_data=_safe_audit_data(
                    decision=decision,
                    action_id=action.id,
                    reason_codes=["REVIEWER_DENIED"],
                    previous_status=previous_status,
                ),
                correlation_id=action.correlation_id,
            )
            session.commit()
        except SQLAlchemyError as exc:
            session.rollback()
            logger.error(
                "Database error denying recovery decision: %s",
                exc.__class__.__name__,
                extra={"decision_id": str(decision_id)},
            )
            raise InternalServerError() from exc
        return _build_decision_response(decision, action_id=action.id)

    def _lock_decision_full_bundle(
        self,
        session: Session,
        *,
        decision_id: UUID,
    ) -> tuple[ActionRequest, Execution, list[ExecutionAttempt], RecoveryDecision]:
        """Lock rows in canonical order: Action -> Approval -> Execution -> Attempt -> Decision."""
        parents = self._repo.get_decision_parent_ids(session, decision_id=decision_id)
        if parents is None:
            raise ResourceNotFoundError(
                "Recovery decision was not found.",
                code="RECOVERY_DECISION_NOT_FOUND",
            )
        action_id, execution_id = parents
        action = self._repo.lock_action_for_update(session, action_id=action_id)
        if action is None:
            raise ResourceNotFoundError(
                "Recovery decision was not found.",
                code="RECOVERY_DECISION_NOT_FOUND",
            )
        self._repo.lock_latest_approval_for_update(session, action_id=action.id)
        execution = self._repo.lock_execution_for_update(
            session,
            execution_id=execution_id,
            action_id=action.id,
        )
        if execution is None:
            raise ResourceNotFoundError(
                "Recovery decision was not found.",
                code="RECOVERY_DECISION_NOT_FOUND",
            )
        attempts = self._repo.lock_attempts_for_update(session, execution_id=execution.id)
        decision = self._repo.lock_decision_for_update(
            session,
            decision_id=decision_id,
            execution_id=execution.id,
        )
        if decision is None:
            raise ResourceNotFoundError(
                "Recovery decision was not found.",
                code="RECOVERY_DECISION_NOT_FOUND",
            )
        return action, execution, attempts, decision

    def _has_active_reconciliation_claim(
        self,
        session: Session,
        *,
        execution_id: UUID,
        now: datetime,
    ) -> bool:
        """Return True if an unfinalized, unexpired reconciliation claim exists."""
        audit_events = self._repo.list_audit_events_for_execution(
            session,
            execution_id=execution_id,
        )
        claims = [
            ev for ev in audit_events if ev.event_type == "execution.reconciliation_attempted"
        ]
        if not claims:
            return False
        latest_claim = claims[-1]
        data = latest_claim.event_data if isinstance(latest_claim.event_data, dict) else {}
        claim_token = data.get("claim_token")
        lease_exp = parse_iso_utc(data.get("lease_expires_at"))
        if lease_exp is None or lease_exp <= now:
            return False
        terminal_types = {
            "execution.reconciled_succeeded",
            "execution.reconciled_failed",
            "execution.reconciliation_absent",
            "execution.reconciliation_indeterminate",
            "execution.escalated",
        }
        has_terminal = any(
            ev.event_type in terminal_types
            and isinstance(ev.event_data, dict)
            and ev.event_data.get("claim_token") == claim_token
            for ev in audit_events
        )
        return not has_terminal

    def cancel_decision(
        self,
        session: Session,
        *,
        reviewer: AuthenticatedReviewer,
        decision_id: UUID,
    ) -> RecoveryDecisionResponse:
        """Cancel a PENDING or unstarted APPROVED recovery decision safely.

        Locks ``ActionRequest -> Approval -> Execution -> ExecutionAttempt -> RecoveryDecision``
        so cancellation and recovery Phase 1 cannot both succeed concurrently.
        """
        action, execution, attempts, decision = self._lock_decision_full_bundle(
            session,
            decision_id=decision_id,
        )
        if decision.status in _TERMINAL_STATUSES:
            session.rollback()
            raise ConflictError(
                "Terminal recovery decisions cannot be cancelled.",
                code="INVALID_RECOVERY_DECISION_TRANSITION",
            )

        now = max(utc_now(), decision.created_at)
        strategy = RecoveryAction(decision.recovery_action)

        if decision.status == RecoveryDecisionStatus.APPROVED.value:
            if strategy is RecoveryAction.RETRY:
                decision_id_str = str(decision.id)
                has_decision_attempt = any(
                    isinstance(att.request_metadata, dict)
                    and att.request_metadata.get("recovery_decision_id") == decision_id_str
                    for att in attempts
                )
                if has_decision_attempt or execution.status in (
                    ExecutionState.EXECUTING.value,
                    ExecutionState.RECOVERY_PENDING.value,
                ):
                    session.rollback()
                    raise ConflictError(
                        "Recovery retry has already started or completed and cannot be cancelled.",
                        code="RECOVERY_OPERATION_ALREADY_STARTED",
                    )
            elif strategy is RecoveryAction.RECONCILE and (
                execution.status == ExecutionState.RECONCILING.value
                or self._has_active_reconciliation_claim(
                    session,
                    execution_id=execution.id,
                    now=now,
                )
            ):
                session.rollback()
                raise ConflictError(
                    "Reconciliation is currently in progress; decision cannot be cancelled.",
                    code="RECONCILIATION_ALREADY_IN_PROGRESS",
                )

        previous_status = decision.status
        decision.status = RecoveryDecisionStatus.CANCELLED.value
        decision.decided_by = reviewer.reviewer_id
        decision.decided_at = now
        decision.updated_at = now

        try:
            self._repo.save_decision(session, decision)
            self._audit_repo.append(
                session,
                event_type="recovery.decision_cancelled",
                actor_type=AuditActorType.HUMAN,
                actor_id=reviewer.reviewer_id,
                action_id=action.id,
                execution_id=execution.id,
                agent_id=action.agent_id,
                description="Recovery decision cancelled by reviewer.",
                event_data=_safe_audit_data(
                    decision=decision,
                    action_id=action.id,
                    reason_codes=["REVIEWER_CANCELLED"],
                    previous_status=previous_status,
                ),
                correlation_id=action.correlation_id,
            )
            session.commit()
        except SQLAlchemyError as exc:
            session.rollback()
            logger.error(
                "Database error cancelling recovery decision: %s",
                exc.__class__.__name__,
                extra={"decision_id": str(decision_id)},
            )
            raise InternalServerError() from exc
        return _build_decision_response(decision, action_id=action.id)

    # ------------------------------------------------------------------
    # 4. RETRY authorization (FAILED / authoritative ABSENT -> RECOVERY_PENDING)
    # ------------------------------------------------------------------

    def _validate_retry_prerequisites_locked(
        self,
        session: Session,
        *,
        action: ActionRequest,
        execution: Execution,
        attempts: list[ExecutionAttempt],
        decision: RecoveryDecision,
        now: datetime,
    ) -> tuple[Agent, object, int]:
        """Revalidate all RETRY invariants under canonical lock order."""
        if decision.status != RecoveryDecisionStatus.APPROVED.value:
            raise ConflictError(
                "Recovery decision must be APPROVED before execution.",
                code="INVALID_RECOVERY_DECISION_TRANSITION",
            )
        if decision.recovery_action != RecoveryAction.RETRY.value:
            raise ConflictError(
                "Decision is not a RETRY recovery decision.",
                code="INVALID_RECOVERY_ACTION",
            )

        snap_ok, max_total_attempts, earliest_retry_at = validate_eligibility_snapshot(
            decision.details
        )
        if not snap_ok or max_total_attempts is None or earliest_retry_at is None:
            raise ConflictError(
                "Recovery decision snapshot is missing or invalid.",
                code="INVALID_ELIGIBILITY_SNAPSHOT",
            )

        if now < earliest_retry_at:
            raise ConflictError(
                "Retry backoff window is still active.",
                code="RETRY_BACKOFF_ACTIVE",
                details={"earliest_retry_at": earliest_retry_at.isoformat()},
            )

        if len(attempts) >= max_total_attempts:
            raise ConflictError(
                "Maximum total retry attempts reached.",
                code="MAX_RETRY_ATTEMPTS_EXCEEDED",
            )

        agent = self._repo.get_agent(session, agent_id=action.agent_id)
        if agent is None or agent.status != AgentStatus.ACTIVE.value:
            raise ConflictError(
                "Agent is not active; retry cannot be authorized.",
                code="AGENT_NOT_ACTIVE",
            )

        adapter = self._registry.get(action.action_type)
        if adapter is None:
            raise ConflictError(
                "No execution adapter is registered for this action type.",
                code="ADAPTER_UNAVAILABLE",
            )

        # Re-evaluate against current persisted diagnosis, policy snapshot, and capabilities.
        # When authorize_retry() already moved Execution to RECOVERY_PENDING, diagnose against
        # the underlying persisted basis state (read-only) without mutating the ORM row.
        audit_events = self._repo.list_audit_events_for_execution(
            session,
            execution_id=execution.id,
        )
        latest_risk = self._repo.get_latest_risk_assessment(session, action_id=action.id)
        if execution.status == ExecutionState.RECOVERY_PENDING.value:
            from app.modules.diagnosis.analyzer import FailureCauseAnalyzer
            from app.modules.diagnosis.classifier import FailureClassifier
            from app.modules.diagnosis.evidence import FailureEvidenceCollector
            from app.modules.diagnosis.schemas import DiagnosisResult
            from app.modules.recovery.strategies import latest_reconciliation_event_for_attempt

            latest_attempt = attempts[-1] if attempts else None
            has_absent = (
                latest_reconciliation_event_for_attempt(audit_events, latest_attempt)
                == "execution.reconciliation_absent"
            )
            if (
                latest_attempt is not None
                and latest_attempt.status
                in (
                    ExecutionAttemptStatus.TIMEOUT.value,
                    ExecutionAttemptStatus.UNKNOWN.value,
                    ExecutionAttemptStatus.STARTED.value,
                )
                and has_absent
            ):
                effective_status = ExecutionState.UNKNOWN.value
                effective_action_status = ActionState.EXECUTING.value
            else:
                effective_status = ExecutionState.FAILED.value
                effective_action_status = ActionState.FAILED.value
            eval_action = ActionRequest(
                id=action.id,
                agent_id=action.agent_id,
                action_type=action.action_type,
                name=action.name,
                description=action.description,
                requested_payload=action.requested_payload,
                context=action.context,
                idempotency_key=action.idempotency_key,
                status=effective_action_status,
                policy_snapshot=action.policy_snapshot,
                correlation_id=action.correlation_id,
                created_at=action.created_at,
                updated_at=action.updated_at,
            )
            eval_execution = Execution(
                id=execution.id,
                action_id=execution.action_id,
                status=effective_status,
                idempotency_key=execution.idempotency_key,
                external_reference=execution.external_reference,
                started_at=execution.started_at,
                completed_at=execution.completed_at,
                verified_at=execution.verified_at,
                result=execution.result,
                error=execution.error,
            )
            settings = self._get_settings()
            adapter_name = (
                latest_attempt.request_metadata.get("adapter")
                if latest_attempt is not None and isinstance(latest_attempt.request_metadata, dict)
                else None
            )
            timeout_seconds = (
                settings.resolve_execution_timeout(adapter_name)
                if isinstance(adapter_name, str) and adapter_name
                else float(settings.execution_timeout_seconds)
            )
            ev = FailureEvidenceCollector().collect(
                action=eval_action,
                execution=eval_execution,
                attempts=attempts,
                audit_events=audit_events,
                now=now,
                stale_after_seconds=float(timeout_seconds + settings.stale_attempt_grace_seconds),
            )
            cls = FailureClassifier().classify(ev)
            analysis = FailureCauseAnalyzer().analyze(ev, cls)
            diagnosis = DiagnosisResult(
                execution_id=analysis.execution_id,
                action_id=analysis.action_id,
                category=analysis.category,
                severity=analysis.severity,
                certainty=analysis.certainty,
                summary=analysis.summary,
                evidence=list(analysis.evidence),
                may_have_executed=analysis.may_have_executed,
                latest_attempt_number=analysis.latest_attempt_number,
                diagnosed_at=now,
            )
        else:
            eval_execution = execution
            diagnosis = self._diagnosis.diagnose_for_reviewer(session, execution_id=execution.id)
        elig = self._evaluator.evaluate(
            recovery_action=RecoveryAction.RETRY,
            agent=agent,
            action=action,
            execution=eval_execution,
            attempts=attempts,
            audit_events=audit_events,
            risk_assessment=latest_risk,
            diagnosis=diagnosis,
            adapter_capabilities=adapter.capabilities,
            max_retry_attempts=max_total_attempts,
            evaluated_at=now,
        )
        if elig.eligibility is RecoveryEligibility.INELIGIBLE:
            raise ConflictError(
                "Retry prerequisites are no longer satisfied.",
                code="RETRY_PREREQUISITES_INVALIDATED",
                details={"reason_codes": [r.code for r in elig.reasons]},
            )

        return agent, adapter, max_total_attempts

    def authorize_retry(
        self,
        session: Session,
        *,
        reviewer: AuthenticatedReviewer,
        decision_id: UUID,
    ) -> RecoveryDecisionResponse:
        """Transition FAILED or authoritative-ABSENT Execution -> RECOVERY_PENDING (no attempt)."""
        parents = self._repo.get_decision_parent_ids(session, decision_id=decision_id)
        if parents is None:
            raise ResourceNotFoundError(
                "Recovery decision was not found.",
                code="RECOVERY_DECISION_NOT_FOUND",
            )
        action_id, execution_id = parents
        action = self._repo.lock_action_for_update(session, action_id=action_id)
        if action is None:
            raise ResourceNotFoundError("Action was not found.", code="ACTION_NOT_FOUND")
        self._repo.lock_latest_approval_for_update(session, action_id=action.id)
        execution = self._repo.lock_execution_for_update(
            session,
            execution_id=execution_id,
            action_id=action.id,
        )
        if execution is None:
            raise ResourceNotFoundError("Execution was not found.", code="EXECUTION_NOT_FOUND")
        attempts = self._repo.lock_attempts_for_update(session, execution_id=execution.id)
        decision = self._repo.lock_decision_for_update(
            session,
            decision_id=decision_id,
            execution_id=execution.id,
        )
        if decision is None:
            raise ResourceNotFoundError(
                "Recovery decision was not found.",
                code="RECOVERY_DECISION_NOT_FOUND",
            )

        if execution.status not in (ExecutionState.FAILED.value, ExecutionState.UNKNOWN.value):
            session.rollback()
            raise ConflictError(
                "Execution state is not eligible for retry authorization.",
                code="EXECUTION_NOT_RETRYABLE",
            )

        now = utc_now()
        try:
            self._validate_retry_prerequisites_locked(
                session,
                action=action,
                execution=execution,
                attempts=attempts,
                decision=decision,
                now=now,
            )
        except ConflictError:
            session.rollback()
            raise

        prev_exec_status = execution.status
        prev_action_status = action.status
        execution.status = ExecutionState.RECOVERY_PENDING.value
        execution.completed_at = None
        action.status = ActionState.EXECUTING.value

        try:
            self._repo.save_execution_and_action(session, execution=execution, action=action)
            self._audit_repo.append(
                session,
                event_type="recovery.execution_authorized",
                actor_type=AuditActorType.HUMAN,
                actor_id=reviewer.reviewer_id,
                action_id=action.id,
                execution_id=execution.id,
                agent_id=action.agent_id,
                description="Approved RETRY authorized; execution moved to RECOVERY_PENDING.",
                event_data=_safe_audit_data(
                    decision=decision,
                    action_id=action.id,
                    reason_codes=["RETRY_AUTHORIZED"],
                    extra={
                        "previous_execution_status": prev_exec_status,
                        "new_execution_status": execution.status,
                        "previous_action_status": prev_action_status,
                        "new_action_status": action.status,
                    },
                ),
                correlation_id=action.correlation_id,
            )
            session.commit()
        except SQLAlchemyError as exc:
            session.rollback()
            logger.error(
                "Database error authorizing retry: %s",
                exc.__class__.__name__,
                extra={"decision_id": str(decision_id)},
            )
            raise InternalServerError() from exc

        return _build_decision_response(decision, action_id=action.id)

    # ------------------------------------------------------------------
    # 5. Controlled execution dispatcher (RETRY, RECONCILE, NO_ACTION, etc.)
    # ------------------------------------------------------------------

    def execute_decision(
        self,
        session: Session,
        *,
        reviewer: AuthenticatedReviewer,
        decision_id: UUID,
    ) -> RecoveryExecutionResponse:
        """Execute an APPROVED recovery decision strictly per strategy lifecycle rules."""
        parents = self._repo.get_decision_parent_ids(session, decision_id=decision_id)
        if parents is None:
            raise ResourceNotFoundError(
                "Recovery decision was not found.",
                code="RECOVERY_DECISION_NOT_FOUND",
            )
        action_id, execution_id = parents
        action = self._repo.lock_action_for_update(session, action_id=action_id)
        if action is None:
            raise ResourceNotFoundError("Action was not found.", code="ACTION_NOT_FOUND")
        self._repo.lock_latest_approval_for_update(session, action_id=action.id)
        execution = self._repo.lock_execution_for_update(
            session,
            execution_id=execution_id,
            action_id=action.id,
        )
        if execution is None:
            raise ResourceNotFoundError("Execution was not found.", code="EXECUTION_NOT_FOUND")
        attempts = self._repo.lock_attempts_for_update(session, execution_id=execution.id)
        decision = self._repo.lock_decision_for_update(
            session,
            decision_id=decision_id,
            execution_id=execution.id,
        )
        if decision is None:
            raise ResourceNotFoundError(
                "Recovery decision was not found.",
                code="RECOVERY_DECISION_NOT_FOUND",
            )

        if decision.status != RecoveryDecisionStatus.APPROVED.value:
            session.rollback()
            raise ConflictError(
                "Only APPROVED recovery decisions can be executed.",
                code="INVALID_RECOVERY_DECISION_TRANSITION",
            )

        strategy = RecoveryAction(decision.recovery_action)

        if strategy is RecoveryAction.COMPENSATE:
            session.rollback()
            raise ConflictError(
                "Compensation execution is not supported by the existing adapter contract.",
                code="COMPENSATION_UNSUPPORTED",
            )
        if strategy is RecoveryAction.WAIT:
            session.rollback()
            raise ConflictError(
                "WAIT decisions remain deferred and are not executable.",
                code="WAIT_DECISION_NOT_EXECUTABLE",
            )
        if strategy is RecoveryAction.ESCALATE:
            session.rollback()
            raise ConflictError(
                "ESCALATE decisions require operator intervention and perform no external call.",
                code="ESCALATE_NO_EXTERNAL_EXECUTION",
            )
        if strategy is RecoveryAction.NO_ACTION:
            return self._execute_no_action_locked(
                session,
                reviewer=reviewer,
                action=action,
                execution=execution,
                decision=decision,
            )
        if strategy is RecoveryAction.RECONCILE:
            # Release row locks before delegating to Week 4 ReconciliationService.
            exec_id = execution.id
            session.rollback()
            return self._execute_reconcile(
                session,
                reviewer=reviewer,
                decision_id=decision_id,
                execution_id=exec_id,
            )
        return self._execute_retry_locked(
            session,
            reviewer=reviewer,
            action=action,
            execution=execution,
            attempts=attempts,
            decision=decision,
        )

    def _execute_no_action_locked(
        self,
        session: Session,
        *,
        reviewer: AuthenticatedReviewer,
        action: ActionRequest,
        execution: Execution,
        decision: RecoveryDecision,
    ) -> RecoveryExecutionResponse:
        now = max(utc_now(), decision.created_at)
        prev_status = decision.status
        decision.status = RecoveryDecisionStatus.EXECUTED.value
        decision.decided_by = reviewer.reviewer_id
        decision.decided_at = now
        decision.updated_at = now
        try:
            self._repo.save_decision(session, decision)
            self._audit_repo.append(
                session,
                event_type="recovery.decision_executed",
                actor_type=AuditActorType.HUMAN,
                actor_id=reviewer.reviewer_id,
                action_id=action.id,
                execution_id=execution.id,
                agent_id=action.agent_id,
                description="NO_ACTION recovery decision marked EXECUTED (no attempt created).",
                event_data=_safe_audit_data(
                    decision=decision,
                    action_id=action.id,
                    reason_codes=["NO_ACTION_COMPLETED"],
                    previous_status=prev_status,
                ),
                correlation_id=action.correlation_id,
            )
            session.commit()
        except SQLAlchemyError as exc:
            session.rollback()
            raise InternalServerError() from exc
        return RecoveryExecutionResponse(
            decision=_build_decision_response(decision, action_id=action.id),
            execution_status=ExecutionState(execution.status),
            action_status=ActionState(action.status),
            outcome_status="NO_ACTION_EXECUTED",
        )

    def _execute_reconcile(
        self,
        session: Session,
        *,
        reviewer: AuthenticatedReviewer,
        decision_id: UUID,
        execution_id: UUID,
    ) -> RecoveryExecutionResponse:
        # Delegate strictly to Week 4 ReconciliationService (reuses leases/claims/backoff).
        # If ReconciliationService raises ConflictError (backoff/active lease), decision stays
        # APPROVED untouched.
        recon_response = self._reconciliation.reconcile_execution(
            session,
            execution_id=execution_id,
        )

        # Reconciliation cycle completed as an operation -> mark decision EXECUTED atomically.
        action, execution, decision = self._lock_decision_bundle(session, decision_id=decision_id)
        if decision.status != RecoveryDecisionStatus.APPROVED.value:
            session.rollback()
            raise ConflictError(
                "Recovery decision is no longer APPROVED.",
                code="INVALID_RECOVERY_DECISION_TRANSITION",
            )
        now = max(utc_now(), decision.created_at)
        prev_status = decision.status
        decision.status = RecoveryDecisionStatus.EXECUTED.value
        decision.decided_by = decision.decided_by or reviewer.reviewer_id
        decision.decided_at = decision.decided_at or now
        decision.updated_at = now
        try:
            self._repo.save_decision(session, decision)
            self._audit_repo.append(
                session,
                event_type="recovery.decision_executed",
                actor_type=AuditActorType.HUMAN,
                actor_id=reviewer.reviewer_id,
                action_id=action.id,
                execution_id=execution.id,
                agent_id=action.agent_id,
                description="Delegated reconciliation operation completed.",
                event_data=_safe_audit_data(
                    decision=decision,
                    action_id=action.id,
                    reason_codes=["RECONCILE_OPERATION_COMPLETED"],
                    previous_status=prev_status,
                    extra={"reconciliation_outcome": recon_response.outcome.value},
                ),
                correlation_id=action.correlation_id,
            )
            session.commit()
        except SQLAlchemyError as exc:
            session.rollback()
            raise InternalServerError() from exc

        return RecoveryExecutionResponse(
            decision=_build_decision_response(decision, action_id=action.id),
            execution_status=recon_response.execution_status,
            action_status=recon_response.action_status,
            reconciliation_outcome=recon_response.outcome,
            outcome_status="RECONCILE_EXECUTED",
        )

    def _execute_retry_locked(
        self,
        session: Session,
        *,
        reviewer: AuthenticatedReviewer,
        action: ActionRequest,
        execution: Execution,
        attempts: list[ExecutionAttempt],
        decision: RecoveryDecision,
    ) -> RecoveryExecutionResponse:
        settings = self._get_settings()
        decision_id_str = str(decision.id)
        if any(
            isinstance(att.request_metadata, dict)
            and att.request_metadata.get("recovery_decision_id") == decision_id_str
            for att in attempts
        ):
            session.rollback()
            raise ConflictError(
                "This recovery decision has already spawned an execution attempt and "
                "cannot be re-executed; reconcile the latest attempt first.",
                code="RECOVERY_DECISION_ALREADY_ATTEMPTED",
            )
        if execution.status not in (
            ExecutionState.FAILED.value,
            ExecutionState.UNKNOWN.value,
            ExecutionState.RECOVERY_PENDING.value,
        ):
            session.rollback()
            raise ConflictError(
                "Execution is not in a retryable state.",
                code="EXECUTION_NOT_RETRYABLE",
            )

        now = utc_now()
        try:
            agent, adapter, _max_total = self._validate_retry_prerequisites_locked(
                session,
                action=action,
                execution=execution,
                attempts=attempts,
                decision=decision,
                now=now,
            )
        except ConflictError:
            session.rollback()
            raise

        # Phase 1: persist Execution=EXECUTING + new STARTED attempt while decision stays APPROVED.
        next_attempt_number = (attempts[-1].attempt_number if attempts else 0) + 1
        attempt_id = uuid4()
        prev_exec_status = execution.status
        prev_action_status = action.status

        new_attempt = ExecutionAttempt(
            id=attempt_id,
            execution_id=execution.id,
            attempt_number=next_attempt_number,
            status=ExecutionAttemptStatus.STARTED.value,
            started_at=now,
            completed_at=None,
            request_metadata={
                "adapter": getattr(adapter, "name", "adapter"),
                "action_type": action.action_type,
                "attempt_number": next_attempt_number,
                "recovery_decision_id": str(decision.id),
            },
            response_metadata={},
        )
        execution.status = ExecutionState.EXECUTING.value
        execution.completed_at = None
        action.status = ActionState.EXECUTING.value

        # Timeout always comes from trusted application config, never untrusted action payload.
        adapter_name = getattr(adapter, "name", "adapter")
        trusted_timeout = settings.resolve_execution_timeout(adapter_name)
        command = ExecutionCommand(
            execution_id=execution.id,
            attempt_id=attempt_id,
            attempt_number=next_attempt_number,
            action_id=action.id,
            agent_id=agent.id,
            agent_environment=agent.environment,
            action_type=action.action_type,
            payload=dict(action.requested_payload or {}),
            context=dict(action.context or {}),
            idempotency_key=execution.idempotency_key,
            correlation_id=action.correlation_id,
            timeout_seconds=trusted_timeout,
        )
        action_id = action.id
        execution_id = execution.id
        decision_id = decision.id
        agent_id = agent.id
        correlation_id = action.correlation_id

        try:
            self._repo.add_attempt_and_update(
                session,
                attempt=new_attempt,
                execution=execution,
                action=action,
            )
            self._audit_repo.append(
                session,
                event_type="recovery.execution_authorized",
                actor_type=AuditActorType.HUMAN,
                actor_id=reviewer.reviewer_id,
                action_id=action_id,
                execution_id=execution_id,
                agent_id=agent_id,
                description="Recovery retry attempt authorized and started.",
                event_data=_safe_audit_data(
                    decision=decision,
                    action_id=action_id,
                    reason_codes=["RETRY_ATTEMPT_STARTED"],
                    extra={
                        "attempt_number": next_attempt_number,
                        "previous_execution_status": prev_exec_status,
                        "new_execution_status": ExecutionState.EXECUTING.value,
                        "previous_action_status": prev_action_status,
                    },
                ),
                correlation_id=correlation_id,
            )
            self._audit_repo.append(
                session,
                event_type="execution.started",
                actor_type=AuditActorType.RECOVERY_ENGINE,
                actor_id=_RECOVERY_ACTOR_ID,
                action_id=action_id,
                execution_id=execution_id,
                agent_id=agent_id,
                description="Recovery execution retry attempt started.",
                event_data={
                    "execution_id": str(execution_id),
                    "attempt_id": str(attempt_id),
                    "attempt_number": next_attempt_number,
                    "adapter": getattr(adapter, "name", "adapter"),
                    "previous_action_state": prev_action_status,
                    "new_action_state": ActionState.EXECUTING.value,
                    "execution_status": ExecutionState.EXECUTING.value,
                },
                correlation_id=correlation_id,
            )
            session.commit()
        except SQLAlchemyError as exc:
            session.rollback()
            logger.error(
                "Database error preparing recovery retry: %s",
                exc.__class__.__name__,
                extra={"decision_id": str(decision_id)},
            )
            raise InternalServerError() from exc

        # Phase 2: Invoke registered adapter OUTSIDE any DB transaction or locks.
        use_isolation = self._isolation_runner is not None or (
            settings.execution_isolation_enabled
            and not getattr(adapter, "is_in_process_mock", False)
        )
        try:
            if use_isolation:
                runner = self._isolation_runner or SubprocessExecutionRunner(
                    grace_terminate_seconds=settings.execution_grace_terminate_seconds,
                    max_request_bytes=settings.execution_ipc_max_request_bytes,
                    max_response_bytes=settings.execution_ipc_max_response_bytes,
                )
                adapter_result = runner.run(
                    adapter_name=adapter_name,
                    command=command,
                    deadline_seconds=trusted_timeout,
                    adapter_env=build_adapter_env(adapter_name, settings),
                ).result
            else:
                adapter_result = adapter.execute(command)  # type: ignore[attr-defined]
        except TimeoutError:
            adapter_result = AdapterResult(
                outcome=AdapterOutcome.TIMEOUT,
                error_type="TimeoutError",
                error_message="Recovery adapter timed out; outcome is UNKNOWN.",
            )
        except Exception as exc:  # noqa: BLE001 — fail safe to UNKNOWN
            adapter_result = unknown_result_for_exception(exc)

        if not isinstance(adapter_result, AdapterResult) or not isinstance(
            adapter_result.outcome, AdapterOutcome
        ):
            adapter_result = AdapterResult(
                outcome=AdapterOutcome.UNKNOWN,
                error_type="MalformedAdapterResult",
                error_message="Recovery adapter returned a malformed result.",
            )

        # Phase 3: Re-lock in canonical order and finalize atomically.
        mapped = map_adapter_result(adapter_result)
        done_at = max(utc_now(), now)

        try:
            locked_action = self._repo.lock_action_for_update(session, action_id=action_id)
            if locked_action is None:
                session.rollback()
                raise InternalServerError()
            locked_exec = self._repo.lock_execution_for_update(
                session,
                execution_id=execution_id,
                action_id=locked_action.id,
            )
            if locked_exec is None:
                session.rollback()
                raise InternalServerError()
            locked_attempt = self._repo.lock_attempt_for_update(
                session,
                attempt_id=attempt_id,
                execution_id=locked_exec.id,
            )
            locked_decision = self._repo.lock_decision_for_update(
                session,
                decision_id=decision_id,
                execution_id=locked_exec.id,
            )
            if locked_attempt is None or locked_decision is None:
                session.rollback()
                raise InternalServerError()

            if locked_attempt.status != ExecutionAttemptStatus.STARTED.value:
                session.rollback()
                raise ConflictError(
                    "Recovery attempt was already finalized concurrently.",
                    code="ATTEMPT_ALREADY_FINALIZED",
                )

            if locked_decision.status != RecoveryDecisionStatus.APPROVED.value:
                session.rollback()
                raise ConflictError(
                    "Recovery decision is no longer APPROVED.",
                    code="INVALID_RECOVERY_DECISION_TRANSITION",
                )

            locked_attempt.status = mapped.attempt_status.value
            locked_attempt.completed_at = done_at
            locked_attempt.response_metadata = dict(adapter_result.response_metadata or {})
            locked_attempt.external_reference = adapter_result.external_reference
            locked_attempt.error_type = adapter_result.error_type
            locked_attempt.error_message = adapter_result.error_message

            locked_exec.status = mapped.execution_status.value
            if adapter_result.external_reference is not None:
                locked_exec.external_reference = adapter_result.external_reference
            locked_exec.completed_at = done_at if mapped.set_execution_completed_at else None
            locked_exec.verified_at = None
            if adapter_result.outcome is AdapterOutcome.SUCCEEDED:
                locked_exec.result = dict(adapter_result.result_summary or {})
                locked_exec.error = {}
            else:
                locked_exec.error = _build_error_payload(adapter_result)

            locked_action.status = mapped.action_status.value

            is_definitive = adapter_result.outcome in (
                AdapterOutcome.SUCCEEDED,
                AdapterOutcome.FAILED,
            )
            if is_definitive:
                prev_dec_status = locked_decision.status
                locked_decision.status = RecoveryDecisionStatus.EXECUTED.value
                locked_decision.updated_at = max(done_at, locked_decision.created_at)
                dec_event_type = "recovery.decision_executed"
                dec_desc = (
                    f"Recovery retry completed definitively ({adapter_result.outcome.value})."
                )
                outcome_status = f"RETRY_{adapter_result.outcome.value}"
            else:
                # Keep decision APPROVED on TIMEOUT / UNKNOWN until Week 4 reconciliation resolves.
                prev_dec_status = locked_decision.status
                locked_decision.updated_at = max(done_at, locked_decision.created_at)
                dec_event_type = "recovery.execution_ambiguous"
                dec_desc = "Recovery retry outcome is ambiguous; decision remains APPROVED."
                outcome_status = f"RETRY_{adapter_result.outcome.value}"

            self._repo.save_retry_finalization(
                session,
                attempt=locked_attempt,
                execution=locked_exec,
                action=locked_action,
                decision=locked_decision,
            )
            self._audit_repo.append(
                session,
                event_type=mapped.audit_event_type,
                actor_type=AuditActorType.RECOVERY_ENGINE,
                actor_id=_RECOVERY_ACTOR_ID,
                action_id=locked_action.id,
                execution_id=locked_exec.id,
                agent_id=agent_id,
                description=mapped.description,
                event_data={
                    "execution_id": str(locked_exec.id),
                    "attempt_id": str(locked_attempt.id),
                    "attempt_number": locked_attempt.attempt_number,
                    "new_execution_status": locked_exec.status,
                    "attempt_status": locked_attempt.status,
                    "new_action_state": locked_action.status,
                },
                correlation_id=correlation_id,
            )
            self._audit_repo.append(
                session,
                event_type=dec_event_type,
                actor_type=AuditActorType.RECOVERY_ENGINE,
                actor_id=_RECOVERY_ACTOR_ID,
                action_id=locked_action.id,
                execution_id=locked_exec.id,
                agent_id=agent_id,
                description=dec_desc,
                event_data=_safe_audit_data(
                    decision=locked_decision,
                    action_id=locked_action.id,
                    reason_codes=[outcome_status],
                    previous_status=prev_dec_status,
                    extra={"attempt_number": next_attempt_number},
                ),
                correlation_id=correlation_id,
            )
            session.commit()
        except (ConflictError, InternalServerError):
            raise
        except SQLAlchemyError as exc:
            session.rollback()
            logger.error(
                "Database error finalizing recovery retry: %s",
                exc.__class__.__name__,
                extra={"decision_id": str(decision_id)},
            )
            raise InternalServerError() from exc

        return RecoveryExecutionResponse(
            decision=_build_decision_response(locked_decision, action_id=locked_action.id),
            execution_status=ExecutionState(locked_exec.status),
            action_status=ActionState(locked_action.status),
            attempt_number=next_attempt_number,
            outcome_status=outcome_status,
        )
