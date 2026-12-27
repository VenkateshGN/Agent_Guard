"""Read-only orchestration service for /api/v1/dashboard endpoints (Week 6 Step 6C)."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy.orm import Session

from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    ApprovalStatus,
    AuditActorType,
    ExecutionAttemptStatus,
    ExecutionState,
    RecoveryAction,
    RecoveryDecisionStatus,
    RiskLevel,
)
from app.core.exceptions import ResourceNotFoundError
from app.core.pagination import validate_page_offset
from app.modules.dashboard.filters import (
    sanitize_audit_event_data,
    sanitize_reason_text,
    sanitize_safe_ref,
    sanitize_search_term,
    validate_date_range,
)
from app.modules.dashboard.repository import DashboardRepository
from app.modules.dashboard.schemas import (
    DashboardActionDetailResponse,
    DashboardActionItem,
    DashboardAgentDetailResponse,
    DashboardAgentItem,
    DashboardAgentStats,
    DashboardApprovalItem,
    DashboardAttemptItem,
    DashboardAuditEventItem,
    DashboardAuditRef,
    DashboardDiagnosisResponse,
    DashboardExecutionDetailResponse,
    DashboardExecutionSummary,
    DashboardOverviewResponse,
    DashboardPolicySummary,
    DashboardRecoveryDecisionDetailResponse,
    DashboardRecoveryDecisionItem,
    DashboardRiskSummary,
    PaginatedResponse,
)
from app.modules.diagnosis.schemas import DiagnosisResult, FailureCategory, FailureCertainty
from app.modules.diagnosis.service import FailureDiagnosisService
from app.modules.recovery.snapshots import parse_iso_utc


def _suggest_next_step(diagnosis: DiagnosisResult) -> str:
    if (
        diagnosis.category is FailureCategory.VERIFICATION_DISCREPANCY
        or diagnosis.certainty is FailureCertainty.CONFIRMED_EXECUTED_INCONSISTENT
    ):
        return RecoveryAction.ESCALATE.value
    if diagnosis.certainty is FailureCertainty.POTENTIALLY_EXECUTED:
        return RecoveryAction.RECONCILE.value
    if diagnosis.certainty is FailureCertainty.CONFIRMED_NO_SIDE_EFFECT:
        return RecoveryAction.RETRY.value
    return RecoveryAction.ESCALATE.value


def _to_diagnosis_response(diagnosis: DiagnosisResult) -> DashboardDiagnosisResponse:
    return DashboardDiagnosisResponse(
        execution_id=diagnosis.execution_id,
        action_id=diagnosis.action_id,
        category=diagnosis.category,
        severity=diagnosis.severity,
        certainty=diagnosis.certainty,
        may_have_executed=diagnosis.may_have_executed,
        summary=diagnosis.summary,
        evidence=diagnosis.evidence,
        suggested_next_step=_suggest_next_step(diagnosis),
        latest_attempt_number=diagnosis.latest_attempt_number,
        diagnosed_at=diagnosis.diagnosed_at,
    )


def _policy_summary(snapshot: object) -> DashboardPolicySummary | None:
    if not isinstance(snapshot, dict) or not snapshot:
        return None
    return DashboardPolicySummary(
        final_effect=(
            snapshot["final_effect"] if isinstance(snapshot.get("final_effect"), str) else None
        ),
        reason_code=(
            snapshot["reason_code"] if isinstance(snapshot.get("reason_code"), str) else None
        ),
        winning_policy_version=(
            snapshot["winning_policy_version"]
            if isinstance(snapshot.get("winning_policy_version"), int)
            and not isinstance(snapshot.get("winning_policy_version"), bool)
            else None
        ),
        evaluated_policy_count=(
            snapshot["evaluated_policy_count"]
            if isinstance(snapshot.get("evaluated_policy_count"), int)
            and not isinstance(snapshot.get("evaluated_policy_count"), bool)
            else None
        ),
    )


def _verification_status(execution_status: str, verified_at: datetime | None, audits) -> str:
    if verified_at is not None:
        return "VERIFIED"
    if any(ev.event_type == "execution.verification_discrepancy" for ev in audits):
        return "DISCREPANCY"
    if any(ev.event_type == "execution.verification_indeterminate" for ev in audits):
        return "INDETERMINATE"
    if execution_status == ExecutionState.SUCCEEDED.value:
        return "UNVERIFIED"
    return "NOT_APPLICABLE"


def _to_decision_item(row) -> DashboardRecoveryDecisionItem:
    return DashboardRecoveryDecisionItem(
        id=row.id,
        execution_id=row.execution_id,
        recovery_action=RecoveryAction(row.recovery_action),
        status=RecoveryDecisionStatus(row.status),
        reason=sanitize_reason_text(row.reason),
        decided_by=row.decided_by,
        created_at=row.created_at,
        decided_at=row.decided_at,
        updated_at=row.updated_at,
    )


class DashboardService:
    """Strictly read-only administrative observability service."""

    def __init__(
        self,
        *,
        repository: DashboardRepository | None = None,
        diagnosis_service: FailureDiagnosisService | None = None,
    ) -> None:
        self._repo = repository or DashboardRepository()
        self._diagnosis = diagnosis_service or FailureDiagnosisService()

    def get_overview(self, session: Session) -> DashboardOverviewResponse:
        return DashboardOverviewResponse(**self._repo.get_overview_counts(session))

    def list_agents(
        self,
        session: Session,
        *,
        limit: int,
        offset: int,
        search: str | None = None,
        status: AgentStatus | None = None,
        environment: AgentEnvironment | None = None,
    ) -> PaginatedResponse[DashboardAgentItem]:
        validate_page_offset(offset)
        rows, total = self._repo.list_agents(
            session,
            limit=limit,
            offset=offset,
            search=sanitize_search_term(search),
            status=status,
            environment=environment,
        )
        return PaginatedResponse(
            items=[DashboardAgentItem.model_validate(row) for row in rows],
            total=total,
            limit=limit,
            offset=offset,
        )

    def get_agent_detail(self, session: Session, *, agent_id: UUID) -> DashboardAgentDetailResponse:
        loaded = self._repo.get_agent_with_stats(session, agent_id=agent_id)
        if loaded is None:
            raise ResourceNotFoundError("Agent was not found.", code="AGENT_NOT_FOUND")
        agent, stats = loaded
        return DashboardAgentDetailResponse(
            agent=DashboardAgentItem.model_validate(agent),
            stats=DashboardAgentStats(**stats),
        )

    def list_actions(
        self,
        session: Session,
        *,
        limit: int,
        offset: int,
        agent_id: UUID | None = None,
        action_type: str | None = None,
        status: ActionState | None = None,
        correlation_id: str | None = None,
        created_from: datetime | None = None,
        created_to: datetime | None = None,
    ) -> PaginatedResponse[DashboardActionItem]:
        validate_page_offset(offset)
        start, end = validate_date_range(created_from, created_to)
        rows, total = self._repo.list_actions(
            session,
            limit=limit,
            offset=offset,
            agent_id=agent_id,
            action_type=action_type.strip() if action_type else None,
            status=status,
            correlation_id=sanitize_search_term(correlation_id),
            created_from=start,
            created_to=end,
        )
        return PaginatedResponse(
            items=[
                DashboardActionItem(
                    id=action.id,
                    agent_id=action.agent_id,
                    agent_name=agent_name,
                    action_type=action.action_type,
                    name=action.name,
                    status=ActionState(action.status),
                    correlation_id=action.correlation_id,
                    created_at=action.created_at,
                    updated_at=action.updated_at,
                )
                for action, agent_name in rows
            ],
            total=total,
            limit=limit,
            offset=offset,
        )

    def get_action_detail(
        self, session: Session, *, action_id: UUID
    ) -> DashboardActionDetailResponse:
        loaded = self._repo.get_action_detail_bundle(session, action_id=action_id)
        if loaded is None:
            raise ResourceNotFoundError("Action was not found.", code="ACTION_NOT_FOUND")
        action, agent_name, risk, approval, exec_tuple, audits = loaded
        return DashboardActionDetailResponse(
            action=DashboardActionItem(
                id=action.id,
                agent_id=action.agent_id,
                agent_name=agent_name,
                action_type=action.action_type,
                name=action.name,
                status=ActionState(action.status),
                correlation_id=action.correlation_id,
                created_at=action.created_at,
                updated_at=action.updated_at,
            ),
            description=action.description,
            evaluation_status=(
                "NOT_EVALUATED" if action.status == ActionState.RECEIVED.value else action.status
            ),
            policy=_policy_summary(action.policy_snapshot),
            risk_assessment=(
                DashboardRiskSummary(
                    id=risk.id,
                    risk_score=risk.risk_score,
                    risk_level=RiskLevel(risk.risk_level),
                    evaluated_policy_version=risk.evaluated_policy_version,
                    created_at=risk.created_at,
                )
                if risk is not None
                else None
            ),
            approval=(
                DashboardApprovalItem(
                    id=approval.id,
                    action_id=approval.action_id,
                    status=ApprovalStatus(approval.status),
                    created_at=approval.created_at,
                    expires_at=approval.expires_at,
                    decided_at=approval.decided_at,
                    approver_id=approval.approver_id,
                )
                if approval is not None
                else None
            ),
            execution=(
                DashboardExecutionSummary(
                    id=exec_tuple[0].id,
                    action_id=exec_tuple[0].action_id,
                    agent_id=action.agent_id,
                    status=ExecutionState(exec_tuple[0].status),
                    attempt_count=exec_tuple[1],
                    external_reference=sanitize_safe_ref(exec_tuple[0].external_reference),
                    created_at=exec_tuple[0].created_at,
                    completed_at=exec_tuple[0].completed_at,
                    verified_at=exec_tuple[0].verified_at,
                )
                if exec_tuple is not None
                else None
            ),
            audit_events=[
                DashboardAuditRef(
                    id=ev.id,
                    event_type=ev.event_type,
                    actor_type=AuditActorType(ev.actor_type),
                    actor_id=ev.actor_id,
                    created_at=ev.created_at,
                )
                for ev in audits
            ],
        )

    def list_approvals(
        self,
        session: Session,
        *,
        limit: int,
        offset: int,
        status: ApprovalStatus | None = None,
        action_id: UUID | None = None,
        created_from: datetime | None = None,
        created_to: datetime | None = None,
    ) -> PaginatedResponse[DashboardApprovalItem]:
        validate_page_offset(offset)
        start, end = validate_date_range(created_from, created_to)
        rows, total = self._repo.list_approvals(
            session,
            limit=limit,
            offset=offset,
            status=status,
            action_id=action_id,
            created_from=start,
            created_to=end,
        )
        return PaginatedResponse(
            items=[
                DashboardApprovalItem(
                    id=row.id,
                    action_id=row.action_id,
                    status=ApprovalStatus(row.status),
                    created_at=row.created_at,
                    expires_at=row.expires_at,
                    decided_at=row.decided_at,
                    approver_id=row.approver_id,
                )
                for row in rows
            ],
            total=total,
            limit=limit,
            offset=offset,
        )

    def list_executions(
        self,
        session: Session,
        *,
        limit: int,
        offset: int,
        status: ExecutionState | None = None,
        agent_id: UUID | None = None,
        action_id: UUID | None = None,
        created_from: datetime | None = None,
        created_to: datetime | None = None,
    ) -> PaginatedResponse[DashboardExecutionSummary]:
        validate_page_offset(offset)
        start, end = validate_date_range(created_from, created_to)
        rows, total = self._repo.list_executions(
            session,
            limit=limit,
            offset=offset,
            status=status,
            agent_id=agent_id,
            action_id=action_id,
            created_from=start,
            created_to=end,
        )
        return PaginatedResponse(
            items=[
                DashboardExecutionSummary(
                    id=ex.id,
                    action_id=ex.action_id,
                    agent_id=ag_id,
                    status=ExecutionState(ex.status),
                    attempt_count=att_count,
                    external_reference=sanitize_safe_ref(ex.external_reference),
                    created_at=ex.created_at,
                    completed_at=ex.completed_at,
                    verified_at=ex.verified_at,
                )
                for ex, ag_id, att_count in rows
            ],
            total=total,
            limit=limit,
            offset=offset,
        )

    def get_execution_detail(
        self, session: Session, *, execution_id: UUID
    ) -> DashboardExecutionDetailResponse:
        loaded = self._repo.get_execution_detail_bundle(session, execution_id=execution_id)
        if loaded is None:
            raise ResourceNotFoundError("Execution was not found.", code="EXECUTION_NOT_FOUND")
        execution, agent_id, attempts, decisions, audits = loaded
        diagnosis = self._diagnosis.diagnose_for_reviewer(session, execution_id=execution.id)
        return DashboardExecutionDetailResponse(
            execution=DashboardExecutionSummary(
                id=execution.id,
                action_id=execution.action_id,
                agent_id=agent_id,
                status=ExecutionState(execution.status),
                attempt_count=len(attempts),
                external_reference=sanitize_safe_ref(execution.external_reference),
                created_at=execution.created_at,
                completed_at=execution.completed_at,
                verified_at=execution.verified_at,
            ),
            verification_status=_verification_status(
                execution.status, execution.verified_at, audits
            ),
            attempts=[
                DashboardAttemptItem(
                    id=att.id,
                    attempt_number=att.attempt_number,
                    status=ExecutionAttemptStatus(att.status),
                    error_type=att.error_type,
                    external_reference=sanitize_safe_ref(att.external_reference),
                    started_at=att.started_at,
                    completed_at=att.completed_at,
                )
                for att in attempts
            ],
            diagnosis=_to_diagnosis_response(diagnosis),
            recovery_decisions=[_to_decision_item(d) for d in decisions],
            audit_events=[
                DashboardAuditRef(
                    id=ev.id,
                    event_type=ev.event_type,
                    actor_type=AuditActorType(ev.actor_type),
                    actor_id=ev.actor_id,
                    created_at=ev.created_at,
                )
                for ev in audits
            ],
        )

    def get_execution_diagnosis(
        self, session: Session, *, execution_id: UUID
    ) -> DashboardDiagnosisResponse:
        diagnosis = self._diagnosis.diagnose_for_reviewer(session, execution_id=execution_id)
        return _to_diagnosis_response(diagnosis)

    def list_recovery_decisions(
        self,
        session: Session,
        *,
        limit: int,
        offset: int,
        recovery_action: RecoveryAction | None = None,
        status: RecoveryDecisionStatus | None = None,
        execution_id: UUID | None = None,
        created_from: datetime | None = None,
        created_to: datetime | None = None,
    ) -> PaginatedResponse[DashboardRecoveryDecisionItem]:
        validate_page_offset(offset)
        start, end = validate_date_range(created_from, created_to)
        rows, total = self._repo.list_recovery_decisions(
            session,
            limit=limit,
            offset=offset,
            recovery_action=recovery_action,
            status=status,
            execution_id=execution_id,
            created_from=start,
            created_to=end,
        )
        return PaginatedResponse(
            items=[_to_decision_item(row) for row in rows],
            total=total,
            limit=limit,
            offset=offset,
        )

    def get_recovery_decision_detail(
        self, session: Session, *, decision_id: UUID
    ) -> DashboardRecoveryDecisionDetailResponse:
        loaded = self._repo.get_recovery_decision_detail(session, decision_id=decision_id)
        if loaded is None:
            raise ResourceNotFoundError(
                "Recovery decision was not found.",
                code="RECOVERY_DECISION_NOT_FOUND",
            )
        decision, action_id = loaded
        details = decision.details if isinstance(decision.details, dict) else {}
        raw_codes = details.get("eligibility_reason_codes")
        reason_codes = (
            [c for c in raw_codes if isinstance(c, str)] if isinstance(raw_codes, list) else []
        )
        return DashboardRecoveryDecisionDetailResponse(
            decision=_to_decision_item(decision),
            action_id=action_id,
            diagnosis_category=(
                details["diagnosis_category"]
                if isinstance(details.get("diagnosis_category"), str)
                else None
            ),
            diagnosis_certainty=(
                details["diagnosis_certainty"]
                if isinstance(details.get("diagnosis_certainty"), str)
                else None
            ),
            risk_level=(
                details["risk_level"] if isinstance(details.get("risk_level"), str) else None
            ),
            is_financial=(
                details["is_financial"] if isinstance(details.get("is_financial"), bool) else None
            ),
            requires_human_approval=(
                details["requires_human_approval"]
                if isinstance(details.get("requires_human_approval"), bool)
                else None
            ),
            max_total_attempts=(
                details["max_total_attempts"]
                if isinstance(details.get("max_total_attempts"), int)
                and not isinstance(details.get("max_total_attempts"), bool)
                else None
            ),
            current_attempt_count=(
                details["current_attempt_count"]
                if isinstance(details.get("current_attempt_count"), int)
                and not isinstance(details.get("current_attempt_count"), bool)
                else None
            ),
            eligibility_reason_codes=reason_codes,
            earliest_retry_at=parse_iso_utc(details.get("earliest_retry_at")),
        )

    def list_audit_events(
        self,
        session: Session,
        *,
        limit: int,
        offset: int,
        event_type: str | None = None,
        actor_type: AuditActorType | None = None,
        action_id: UUID | None = None,
        execution_id: UUID | None = None,
        created_from: datetime | None = None,
        created_to: datetime | None = None,
    ) -> PaginatedResponse[DashboardAuditEventItem]:
        validate_page_offset(offset)
        start, end = validate_date_range(created_from, created_to)
        rows, total = self._repo.list_audit_events(
            session,
            limit=limit,
            offset=offset,
            event_type=event_type.strip() if event_type else None,
            actor_type=actor_type,
            action_id=action_id,
            execution_id=execution_id,
            created_from=start,
            created_to=end,
        )
        return PaginatedResponse(
            items=[
                DashboardAuditEventItem(
                    id=ev.id,
                    event_type=ev.event_type,
                    actor_type=AuditActorType(ev.actor_type),
                    actor_id=ev.actor_id,
                    action_id=ev.action_id,
                    execution_id=ev.execution_id,
                    created_at=ev.created_at,
                    event_data=sanitize_audit_event_data(ev.event_data),
                )
                for ev in rows
            ],
            total=total,
            limit=limit,
            offset=offset,
        )
