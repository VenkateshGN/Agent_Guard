"""Evaluation Orchestrator coordinating Safety -> Policy -> Risk -> Atomic Persistence.

Strict boundaries:
- Never executes external business actions.
- Never creates Execution or ExecutionAttempt records.
- Never overrides a Safety failure or Policy DENY with risk scoring.
- Never commits a transient VALIDATING state; each evaluation commits atomically once.
- Always locks ActionRequest (FOR UPDATE) before evaluating to prevent duplicate races.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from uuid import UUID

from pydantic import ValidationError
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.enums import (
    ActionState,
    ApprovalStatus,
    AuditActorType,
    PolicyEffect,
    RiskLevel,
)
from app.core.exceptions import InternalServerError, ResourceNotFoundError
from app.core.logging import get_logger
from app.db.base import utc_now
from app.db.models import ActionRequest, Agent, Approval, AuditEvent, RiskAssessment
from app.modules.audit.repository import AuditRepository
from app.modules.evaluation.repository import EvaluationRepository
from app.modules.evaluation.schemas import (
    ApprovalSummaryResponse,
    EvaluationResponse,
    PolicySummaryResponse,
    RiskAssessmentSummaryResponse,
    SafetyFindingSummary,
    SafetySummaryResponse,
)
from app.modules.policy import (
    DEFAULT_APPROVAL_TIMEOUT_MINUTES,
    PolicyEvaluationResult,
    PolicyLike,
    PolicyRepository,
    PolicyRulesSchema,
    evaluate_policies,
)
from app.modules.risk import RiskScoringConfig, assess_risk
from app.modules.safety import evaluate_safety

logger = get_logger(__name__)

_PENDING_APPROVAL_INDEX = "uq_approvals_one_pending_per_action"


@dataclass(frozen=True, slots=True)
class EvaluationOutcome:
    """Wrapper returned by EvaluationService.evaluate_action()."""

    response: EvaluationResponse
    is_replay: bool


def _extract_winning_sensitivity(
    policy_result: PolicyEvaluationResult,
    policies: list[PolicyLike],
) -> RiskLevel | None:
    """Read optional sensitivity hint from the winning policy without modifying Step 3C."""
    if policy_result.winning_policy_id is None:
        return None
    for policy in policies:
        if str(policy.id) == policy_result.winning_policy_id:
            try:
                validated = PolicyRulesSchema.model_validate(policy.rules)
            except ValidationError:
                return None
            return validated.sensitivity
    return None


def _is_pending_approval_conflict(exc: IntegrityError) -> bool:
    orig = exc.orig
    diag = getattr(orig, "diag", None)
    constraint_name = getattr(diag, "constraint_name", None)
    if constraint_name is not None:
        return constraint_name == _PENDING_APPROVAL_INDEX
    return _PENDING_APPROVAL_INDEX in str(orig)


def _policy_summary_from_snapshot(snapshot: dict | None) -> PolicySummaryResponse | None:
    if not snapshot or "final_effect" not in snapshot:
        return None
    return PolicySummaryResponse(
        decision=str(snapshot["final_effect"]),
        reason_code=str(snapshot.get("reason_code", "UNKNOWN")),
        evaluated_policy_count=int(snapshot.get("evaluated_policy_count", 0)),
        evaluated_policy_version=snapshot.get("winning_policy_version"),
    )


def _safety_summary_from_audits(
    audits: list[AuditEvent],
    action_status: str,
) -> SafetySummaryResponse | None:
    for event in reversed(audits):
        if event.event_type == "action.safety_rejected":
            data = event.event_data or {}
            raw_findings = data.get("findings", [])
            findings = [
                SafetyFindingSummary(code=str(f.get("code", "")), path=str(f.get("path", "")))
                for f in raw_findings
                if isinstance(f, dict)
            ]
            reason_codes = [str(code) for code in data.get("reason_codes", [])]
            return SafetySummaryResponse(
                passed=False,
                reason_codes=reason_codes,
                findings=findings,
            )
    if action_status != ActionState.RECEIVED.value:
        return SafetySummaryResponse(passed=True, reason_codes=[], findings=[])
    return None


class EvaluationService:
    """Coordinates Safety, Policy, and Risk engines into one atomic persisted decision."""

    def __init__(
        self,
        *,
        eval_repo: EvaluationRepository | None = None,
        policy_repo: PolicyRepository | None = None,
        audit_repo: AuditRepository | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._eval_repo = eval_repo or EvaluationRepository()
        self._policy_repo = policy_repo or PolicyRepository()
        self._audit_repo = audit_repo or AuditRepository()
        self._settings = settings

    def _get_settings(self) -> Settings:
        return self._settings if self._settings is not None else get_settings()

    def _build_persisted_response(
        self,
        session: Session,
        *,
        action: ActionRequest,
        agent_id: UUID,
        is_replay: bool,
    ) -> EvaluationResponse:
        risk_row = self._eval_repo.get_latest_risk_assessment(
            session,
            action_id=action.id,
            agent_id=agent_id,
        )
        approval_row = self._eval_repo.get_latest_approval(
            session,
            action_id=action.id,
            agent_id=agent_id,
        )
        audits = self._audit_repo.list_for_action_and_agent(
            session,
            action_id=action.id,
            agent_id=agent_id,
        )
        return EvaluationResponse(
            action_id=action.id,
            agent_id=action.agent_id,
            status=ActionState(action.status),
            correlation_id=action.correlation_id,
            idempotent_replay=is_replay,
            safety=_safety_summary_from_audits(audits, action.status),
            policy=_policy_summary_from_snapshot(action.policy_snapshot),
            risk_assessment=(
                RiskAssessmentSummaryResponse.model_validate(risk_row)
                if risk_row is not None
                else None
            ),
            approval=(
                ApprovalSummaryResponse.model_validate(approval_row)
                if approval_row is not None
                else None
            ),
        )

    def evaluate_action(
        self,
        session: Session,
        *,
        agent: Agent,
        action_id: UUID,
    ) -> EvaluationOutcome:
        """Evaluate an agent's RECEIVED action atomically, or replay its persisted result."""
        settings = self._get_settings()
        risk_cfg = RiskScoringConfig.from_settings(settings)

        action = self._eval_repo.get_action_for_update(
            session,
            action_id=action_id,
            agent_id=agent.id,
        )
        if action is None:
            raise ResourceNotFoundError("Requested action was not found.")

        # Idempotent replay for already-evaluated actions (zero duplicate records).
        if action.status != ActionState.RECEIVED.value:
            return EvaluationOutcome(
                response=self._build_persisted_response(
                    session,
                    action=action,
                    agent_id=agent.id,
                    is_replay=True,
                ),
                is_replay=True,
            )

        try:
            # 1. Universal Action Safety Engine (must pass before policy or risk).
            safety_result = evaluate_safety(action)
            safety_summary = SafetySummaryResponse(
                passed=safety_result.passed,
                reason_codes=list(safety_result.reason_codes),
                findings=[
                    SafetyFindingSummary(code=f.code, path=f.path) for f in safety_result.findings
                ],
            )
            if not safety_result.passed:
                action.status = ActionState.REJECTED.value
                session.add(action)
                self._audit_repo.append(
                    session,
                    event_type="action.safety_rejected",
                    actor_type=AuditActorType.SYSTEM,
                    actor_id="evaluation-orchestrator",
                    action_id=action.id,
                    agent_id=agent.id,
                    description="Action rejected by universal safety validation.",
                    event_data={
                        "previous_state": ActionState.RECEIVED.value,
                        "intermediate_state": ActionState.VALIDATING.value,
                        "new_state": ActionState.REJECTED.value,
                        "reason_codes": list(safety_result.reason_codes),
                        "findings": [
                            {"code": f.code, "path": f.path} for f in safety_result.findings
                        ],
                    },
                    correlation_id=action.correlation_id,
                )
                session.commit()
                return EvaluationOutcome(
                    response=EvaluationResponse(
                        action_id=action.id,
                        agent_id=action.agent_id,
                        status=ActionState.REJECTED,
                        correlation_id=action.correlation_id,
                        idempotent_replay=False,
                        safety=safety_summary,
                        policy=None,
                        risk_assessment=None,
                        approval=None,
                    ),
                    is_replay=False,
                )

            # 2. Policy Evaluation Engine (shares configured auto-approval risk cap).
            policies = self._policy_repo.list_active_policies_for_agent(
                session,
                agent_id=agent.id,
            )
            policy_result = evaluate_policies(
                agent_environment=agent.environment,
                action_type=action.action_type,
                requested_payload=action.requested_payload,
                context=action.context,
                policies=policies,
                default_max_auto_approve_risk=settings.default_max_auto_approve_risk,
            )
            action.policy_snapshot = policy_result.snapshot
            policy_summary = PolicySummaryResponse(
                decision=policy_result.final_effect.value,
                reason_code=policy_result.reason_code,
                evaluated_policy_count=len(policy_result.snapshot.get("policies", [])),
                evaluated_policy_version=policy_result.evaluated_policy_version,
            )

            # Policy DENY can never be overridden by risk scoring and creates no Approval.
            if policy_result.final_effect is PolicyEffect.DENY:
                action.status = ActionState.REJECTED.value
                session.add(action)
                self._audit_repo.append(
                    session,
                    event_type="action.policy_denied",
                    actor_type=AuditActorType.POLICY_ENGINE,
                    actor_id="policy-engine",
                    action_id=action.id,
                    agent_id=agent.id,
                    description="Action denied by policy evaluation.",
                    event_data={
                        "previous_state": ActionState.RECEIVED.value,
                        "intermediate_state": ActionState.VALIDATING.value,
                        "new_state": ActionState.REJECTED.value,
                        "reason_code": policy_result.reason_code,
                        "winning_policy_id": policy_result.winning_policy_id,
                        "evaluated_policy_version": policy_result.evaluated_policy_version,
                    },
                    correlation_id=action.correlation_id,
                )
                session.commit()
                return EvaluationOutcome(
                    response=EvaluationResponse(
                        action_id=action.id,
                        agent_id=action.agent_id,
                        status=ActionState.REJECTED,
                        correlation_id=action.correlation_id,
                        idempotent_replay=False,
                        safety=safety_summary,
                        policy=policy_summary,
                        risk_assessment=None,
                        approval=None,
                    ),
                    is_replay=False,
                )

            # 3. Deterministic Risk Assessment Engine.
            explicit_sensitivity = _extract_winning_sensitivity(policy_result, policies)
            risk_result = assess_risk(
                action_type=action.action_type,
                description=action.description,
                requested_payload=action.requested_payload,
                context=action.context,
                agent_environment=agent.environment,
                policy_result=policy_result,
                explicit_sensitivity=explicit_sensitivity,
                config=risk_cfg,
            )
            risk_row = RiskAssessment(
                action_id=action.id,
                risk_score=risk_result.total_score,
                risk_level=risk_result.risk_level.value,
                reason=risk_result.explanation,
                factors=risk_result.to_factors_dict(),
                evaluated_policy_version=risk_result.evaluated_policy_version,
            )
            self._eval_repo.add_risk_assessment(session, risk_row)

            # 4. Final deterministic decision (never creates Execution / ExecutionAttempt).
            approval_row: Approval | None = None
            if risk_result.total_score >= risk_cfg.critical_threshold:
                final_state = ActionState.ESCALATED
                event_type = "action.escalated"
                actor_type = AuditActorType.SYSTEM
                actor_id = "evaluation-orchestrator"
                audit_desc = "Action escalated due to CRITICAL risk score."
            elif (
                policy_result.final_effect is PolicyEffect.REQUIRE_APPROVAL
                or risk_result.total_score > policy_result.effective_max_risk_score_for_auto_approve
            ):
                final_state = ActionState.AWAITING_APPROVAL
                event_type = "approval.requested"
                actor_type = AuditActorType.SYSTEM
                actor_id = "evaluation-orchestrator"
                audit_desc = "Human approval requested following action evaluation."
                now = utc_now()
                timeout_minutes = (
                    policy_result.effective_approval_timeout_minutes
                    if policy_result.effective_approval_timeout_minutes is not None
                    else DEFAULT_APPROVAL_TIMEOUT_MINUTES
                )
                approval_reason = policy_result.approval_reason or (
                    f"Risk score {risk_result.total_score}/100 ({risk_result.risk_level.value}) "
                    "exceeds auto-approval threshold."
                )
                approval_row = Approval(
                    action_id=action.id,
                    status=ApprovalStatus.PENDING.value,
                    requested_at=now,
                    expires_at=now + timedelta(minutes=timeout_minutes),
                    reason=approval_reason,
                )
                self._eval_repo.add_approval(session, approval_row)
            else:
                final_state = ActionState.APPROVED
                event_type = "action.approved"
                actor_type = AuditActorType.POLICY_ENGINE
                actor_id = "evaluation-orchestrator"
                audit_desc = (
                    "Action automatically approved following safety, policy, and risk checks."
                )

            action.status = final_state.value
            session.add(action)
            audit_data = {
                "previous_state": ActionState.RECEIVED.value,
                "intermediate_state": ActionState.VALIDATING.value,
                "new_state": final_state.value,
                "policy_effect": policy_result.final_effect.value,
                "policy_reason_code": policy_result.reason_code,
                "winning_policy_id": policy_result.winning_policy_id,
                "evaluated_policy_version": policy_result.evaluated_policy_version,
                "risk_score": risk_result.total_score,
                "risk_level": risk_result.risk_level.value,
            }
            if approval_row is not None:
                audit_data["approval_id"] = str(approval_row.id)
                audit_data["approval_expires_at"] = (
                    approval_row.expires_at.isoformat()
                    if approval_row.expires_at is not None
                    else None
                )
            self._audit_repo.append(
                session,
                event_type=event_type,
                actor_type=actor_type,
                actor_id=actor_id,
                action_id=action.id,
                agent_id=agent.id,
                description=audit_desc,
                event_data=audit_data,
                correlation_id=action.correlation_id,
            )
            session.commit()
        except IntegrityError as exc:
            session.rollback()
            if _is_pending_approval_conflict(exc):
                existing = self._eval_repo.get_action_for_agent(
                    session,
                    action_id=action_id,
                    agent_id=agent.id,
                )
                if existing is not None and existing.status != ActionState.RECEIVED.value:
                    return EvaluationOutcome(
                        response=self._build_persisted_response(
                            session,
                            action=existing,
                            agent_id=agent.id,
                            is_replay=True,
                        ),
                        is_replay=True,
                    )
            logger.error(
                "Integrity error during action evaluation",
                extra={"agent_id": str(agent.id), "action_id": str(action_id)},
            )
            raise InternalServerError() from exc
        except SQLAlchemyError as exc:
            session.rollback()
            logger.error(
                "Database error during action evaluation: %s",
                exc.__class__.__name__,
                extra={"agent_id": str(agent.id), "action_id": str(action_id)},
            )
            raise InternalServerError() from exc

        logger.info(
            "Action evaluated",
            extra={
                "agent_id": str(agent.id),
                "action_id": str(action.id),
                "status": action.status,
                "correlation_id": action.correlation_id,
            },
        )
        return EvaluationOutcome(
            response=EvaluationResponse(
                action_id=action.id,
                agent_id=action.agent_id,
                status=ActionState(action.status),
                correlation_id=action.correlation_id,
                idempotent_replay=False,
                safety=safety_summary,
                policy=policy_summary,
                risk_assessment=RiskAssessmentSummaryResponse.model_validate(risk_row),
                approval=(
                    ApprovalSummaryResponse.model_validate(approval_row)
                    if approval_row is not None
                    else None
                ),
            ),
            is_replay=False,
        )

    def get_evaluation(
        self,
        session: Session,
        *,
        agent: Agent,
        action_id: UUID,
    ) -> EvaluationResponse:
        """Return safe persisted evaluation summary for an agent-owned action."""
        action = self._eval_repo.get_action_for_agent(
            session,
            action_id=action_id,
            agent_id=agent.id,
        )
        if action is None:
            raise ResourceNotFoundError("Requested action was not found.")
        return self._build_persisted_response(
            session,
            action=action,
            agent_id=agent.id,
            is_replay=False,
        )

    def list_risk_assessments(
        self,
        session: Session,
        *,
        agent: Agent,
        action_id: UUID,
    ) -> list[RiskAssessment]:
        """Return historical RiskAssessments for an agent-owned action (404 otherwise)."""
        action = self._eval_repo.get_action_for_agent(
            session,
            action_id=action_id,
            agent_id=agent.id,
        )
        if action is None:
            raise ResourceNotFoundError("Requested action was not found.")
        return self._eval_repo.list_risk_assessments_for_agent(
            session,
            action_id=action_id,
            agent_id=agent.id,
        )
