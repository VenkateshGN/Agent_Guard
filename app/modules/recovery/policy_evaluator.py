"""Deterministic, read-only RecoveryPolicyEvaluator (Week 5 Step 5D).

Authorization boundary invariants:
- Policy authorization is ALWAYS evaluated first from persisted ``ActionRequest.policy_snapshot``.
- Missing, malformed, unsupported, or DENY policy snapshots fail closed to ``INELIGIBLE``.
- Human approval can NEVER override policy ``DENY``, inactive agent, invalid snapshot,
  invalid risk metadata, ambiguous timeout/UNKNOWN retry, or missing adapter capabilities.
- Financial namespaces (``payment.*``, ``billing.*``, ``refund.*``, ``payout.*``, ``invoice.*``)
  ALWAYS require human approval in the MVP.
- Strictly read-only: NEVER writes RecoveryDecision, Execution, ActionRequest, ExecutionAttempt,
  or AuditEvent records, and never calls external providers.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.enums import AgentStatus, RecoveryAction, RiskLevel
from app.core.exceptions import ResourceNotFoundError
from app.db.base import utc_now
from app.db.models.action_request import ActionRequest
from app.db.models.agent import Agent
from app.db.models.audit_event import AuditEvent
from app.db.models.execution import Execution
from app.db.models.execution_attempt import ExecutionAttempt
from app.db.models.risk_assessment import RiskAssessment
from app.modules.diagnosis.schemas import DiagnosisResult
from app.modules.diagnosis.service import FailureDiagnosisService
from app.modules.execution.adapters.base import AdapterCapabilities
from app.modules.execution.adapters.registry import DEFAULT_ADAPTER_REGISTRY, AdapterRegistry
from app.modules.recovery.eligibility import (
    _build_capability_assessment,
    evaluate_strategy_eligibility,
)
from app.modules.recovery.schemas import (
    EligibilityReason,
    PolicyAuthorizationStatus,
    RecoveryEligibility,
    RecoveryEligibilityResult,
)
from app.modules.recovery.strategies import (
    is_financial_action,
    validate_policy_snapshot,
    validate_risk_assessment,
)


class RecoveryPolicyEvaluator:
    """Evaluates whether a proposed RecoveryAction is auto-approvable, gated, or ineligible."""

    def __init__(
        self,
        *,
        diagnosis_service: FailureDiagnosisService | None = None,
        adapter_registry: AdapterRegistry | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._diagnosis_service = diagnosis_service or FailureDiagnosisService(settings=settings)
        self._registry = adapter_registry or DEFAULT_ADAPTER_REGISTRY
        self._settings = settings

    def _get_settings(self) -> Settings:
        return self._settings if self._settings is not None else get_settings()

    def evaluate(
        self,
        *,
        recovery_action: RecoveryAction,
        agent: Agent,
        action: ActionRequest,
        execution: Execution,
        attempts: Sequence[ExecutionAttempt],
        audit_events: Sequence[AuditEvent],
        risk_assessment: RiskAssessment | None,
        diagnosis: DiagnosisResult,
        adapter_capabilities: AdapterCapabilities | None,
        max_retry_attempts: int | None = None,
        evaluated_at: datetime | None = None,
    ) -> RecoveryEligibilityResult:
        """Pure, deterministic eligibility evaluation from trusted persisted inputs."""
        settings = self._get_settings()
        timestamp = evaluated_at or utc_now()
        max_attempts = (
            max_retry_attempts
            if max_retry_attempts is not None
            else settings.recovery_max_retry_attempts
        )
        financial = is_financial_action(action.action_type)
        reasons: list[EligibilityReason] = []
        ineligible = False
        human_required = False

        # 1. Mandatory agent status check.
        if agent.status != AgentStatus.ACTIVE.value:
            ineligible = True
            reasons.append(
                EligibilityReason(
                    code="AGENT_NOT_ACTIVE",
                    message="Agent is not ACTIVE; recovery is prohibited.",
                )
            )

        # 2. Mandatory first policy authorization gate (persisted historical snapshot).
        policy_result = validate_policy_snapshot(action.policy_snapshot)
        reasons.append(
            EligibilityReason(
                code=policy_result.reason_code,
                message=policy_result.message,
            )
        )
        if policy_result.status in (
            PolicyAuthorizationStatus.INVALID,
            PolicyAuthorizationStatus.DENY,
        ):
            ineligible = True
        elif policy_result.status is PolicyAuthorizationStatus.REQUIRE_APPROVAL:
            human_required = True

        # 3. Persisted latest RiskAssessment check (never recomputes historical risk).
        risk_result = validate_risk_assessment(
            risk_assessment,
            medium_threshold=settings.risk_medium_threshold,
            high_threshold=settings.risk_high_threshold,
            critical_threshold=settings.risk_critical_threshold,
        )
        reasons.append(
            EligibilityReason(
                code=risk_result.reason_code,
                message=risk_result.message,
            )
        )
        if not risk_result.valid:
            ineligible = True
        elif risk_result.missing:
            human_required = True
        elif risk_result.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
            human_required = True
            reasons.append(
                EligibilityReason(
                    code="RISK_LEVEL_REQUIRES_APPROVAL",
                    message=(f"Risk level {risk_result.risk_level.value} requires human approval."),
                )
            )
        elif (
            policy_result.effective_max_risk_score_for_auto_approve is not None
            and risk_result.risk_score is not None
            and risk_result.risk_score > policy_result.effective_max_risk_score_for_auto_approve
        ):
            human_required = True
            reasons.append(
                EligibilityReason(
                    code="RISK_SCORE_EXCEEDS_AUTO_APPROVE_CAP",
                    message=(
                        f"Risk score ({risk_result.risk_score}) exceeds policy auto-approve cap "
                        f"({policy_result.effective_max_risk_score_for_auto_approve})."
                    ),
                )
            )

        # 4. Conservative financial namespace rule (exact namespace match).
        if financial:
            human_required = True
            reasons.append(
                EligibilityReason(
                    code="FINANCIAL_ACTION_REQUIRES_APPROVAL",
                    message="Financial actions always require human approval in the MVP.",
                )
            )

        # 5. Strategy-specific safety, diagnosis certainty, capability & retry-limit checks.
        strategy_eval = evaluate_strategy_eligibility(
            strategy=recovery_action,
            execution=execution,
            attempts=attempts,
            audit_events=audit_events,
            diagnosis=diagnosis,
            capabilities=adapter_capabilities,
            max_retry_attempts=max_attempts,
        )
        reasons.extend(strategy_eval.reasons)
        if not strategy_eval.eligible:
            ineligible = True
        if strategy_eval.force_human_approval:
            human_required = True

        # Determine final closed eligibility state.
        # Ineligibility always wins over human approval; human approval always wins over auto.
        if ineligible:
            eligibility = RecoveryEligibility.INELIGIBLE
            auto_eligible = False
            human_approval_required = False
        elif human_required:
            eligibility = RecoveryEligibility.HUMAN_APPROVAL_REQUIRED
            auto_eligible = False
            human_approval_required = True
        else:
            eligibility = RecoveryEligibility.AUTO_APPROVE_ELIGIBLE
            auto_eligible = True
            human_approval_required = False

        capability_assessment = (
            strategy_eval.capability_assessment
            if strategy_eval.capability_assessment is not None
            else _build_capability_assessment(adapter_capabilities, satisfied=False)
        )

        return RecoveryEligibilityResult(
            execution_id=execution.id,
            action_id=action.id,
            proposed_recovery_action=recovery_action,
            eligibility=eligibility,
            automatic_approval_eligible=auto_eligible,
            human_approval_required=human_approval_required,
            policy_authorization=policy_result.status,
            policy_effect=policy_result.effect,
            risk_level=risk_result.risk_level,
            financial_action=financial,
            diagnosis_category=diagnosis.category,
            diagnosis_certainty=diagnosis.certainty,
            adapter_capabilities=capability_assessment,
            attempt_count=(
                strategy_eval.attempt_count if recovery_action is RecoveryAction.RETRY else None
            ),
            max_retry_attempts=(
                strategy_eval.max_retry_attempts
                if recovery_action is RecoveryAction.RETRY
                else None
            ),
            reasons=reasons,
            evaluated_at=timestamp,
        )

    def evaluate_from_session(
        self,
        session: Session,
        *,
        execution_id: UUID,
        recovery_action: RecoveryAction,
        agent: Agent | None = None,
        evaluated_at: datetime | None = None,
    ) -> RecoveryEligibilityResult:
        """Load trusted persisted records (read-only) and evaluate recovery eligibility.

        Callers cannot supply forged diagnosis, risk scores, or policy effects; all evidence
        is loaded directly from PostgreSQL and derived via ``FailureDiagnosisService``.
        """
        stmt = (
            select(Execution, ActionRequest, Agent)
            .join(ActionRequest, ActionRequest.id == Execution.action_id)
            .join(Agent, Agent.id == ActionRequest.agent_id)
            .where(Execution.id == execution_id)
        )
        if agent is not None:
            stmt = stmt.where(ActionRequest.agent_id == agent.id)
        row = session.execute(stmt).one_or_none()
        if row is None:
            raise ResourceNotFoundError(
                "Execution was not found.",
                code="EXECUTION_NOT_FOUND",
            )
        execution, action, owning_agent = row

        attempts = list(
            session.execute(
                select(ExecutionAttempt)
                .where(ExecutionAttempt.execution_id == execution.id)
                .order_by(ExecutionAttempt.attempt_number.asc(), ExecutionAttempt.id.asc())
            )
            .scalars()
            .all()
        )
        audit_events = list(
            session.execute(
                select(AuditEvent)
                .where(AuditEvent.execution_id == execution.id)
                .order_by(AuditEvent.created_at.asc(), AuditEvent.id.asc())
            )
            .scalars()
            .all()
        )
        latest_risk = session.execute(
            select(RiskAssessment)
            .where(RiskAssessment.action_id == action.id)
            .order_by(RiskAssessment.created_at.desc(), RiskAssessment.id.desc())
            .limit(1)
        ).scalar_one_or_none()

        # Always derive diagnosis server-side from persisted records (never caller-supplied).
        if agent is not None:
            diagnosis = self._diagnosis_service.diagnose_for_agent(
                session,
                agent=agent,
                execution_id=execution.id,
            )
        else:
            diagnosis = self._diagnosis_service.diagnose_for_reviewer(
                session,
                execution_id=execution.id,
            )

        adapter = self._registry.get(action.action_type)
        capabilities = adapter.capabilities if adapter is not None else None

        return self.evaluate(
            recovery_action=recovery_action,
            agent=owning_agent,
            action=action,
            execution=execution,
            attempts=attempts,
            audit_events=audit_events,
            risk_assessment=latest_risk,
            diagnosis=diagnosis,
            adapter_capabilities=capabilities,
            evaluated_at=evaluated_at,
        )
