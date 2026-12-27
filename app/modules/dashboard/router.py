"""Read-only FastAPI router for /api/v1/dashboard (reviewer auth only)."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    ApprovalStatus,
    AuditActorType,
    ExecutionState,
    RecoveryAction,
    RecoveryDecisionStatus,
)
from app.core.pagination import MAX_PAGE_OFFSET
from app.core.rate_limit.dependencies import enforce_rate_limit
from app.core.rate_limit.policies import RateLimitScope
from app.db.session import get_db
from app.modules.dashboard.dependencies import (
    AuthenticatedReviewer,
    require_audit_reader,
    require_dashboard_reviewer,
)
from app.modules.dashboard.filters import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT
from app.modules.dashboard.schemas import (
    DashboardActionDetailResponse,
    DashboardActionItem,
    DashboardAgentDetailResponse,
    DashboardAgentItem,
    DashboardApprovalItem,
    DashboardAuditEventItem,
    DashboardDiagnosisResponse,
    DashboardExecutionDetailResponse,
    DashboardExecutionSummary,
    DashboardOverviewResponse,
    DashboardRecoveryDecisionDetailResponse,
    DashboardRecoveryDecisionItem,
    PaginatedResponse,
)
from app.modules.dashboard.service import DashboardService

router = APIRouter(prefix="/api/v1/dashboard", tags=["Dashboard"])

_dashboard_service = DashboardService()


@router.get("/overview", response_model=DashboardOverviewResponse, status_code=status.HTTP_200_OK)
def get_overview(
    response: Response,
    reviewer: AuthenticatedReviewer = Depends(require_dashboard_reviewer),
    db: Session = Depends(get_db),
) -> DashboardOverviewResponse:
    enforce_rate_limit(
        scope=RateLimitScope.DASHBOARD_READ,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    return _dashboard_service.get_overview(db)


@router.get(
    "/agents",
    response_model=PaginatedResponse[DashboardAgentItem],
    status_code=status.HTTP_200_OK,
)
def list_agents(
    response: Response,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0, le=MAX_PAGE_OFFSET),
    search: str | None = Query(default=None, max_length=128),
    status_filter: AgentStatus | None = Query(default=None, alias="status"),
    environment: AgentEnvironment | None = Query(default=None),
    reviewer: AuthenticatedReviewer = Depends(require_dashboard_reviewer),
    db: Session = Depends(get_db),
) -> PaginatedResponse[DashboardAgentItem]:
    enforce_rate_limit(
        scope=RateLimitScope.DASHBOARD_READ,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    return _dashboard_service.list_agents(
        db,
        limit=limit,
        offset=offset,
        search=search,
        status=status_filter,
        environment=environment,
    )


@router.get(
    "/agents/{agent_id}",
    response_model=DashboardAgentDetailResponse,
    status_code=status.HTTP_200_OK,
)
def get_agent_detail(
    agent_id: UUID,
    response: Response,
    reviewer: AuthenticatedReviewer = Depends(require_dashboard_reviewer),
    db: Session = Depends(get_db),
) -> DashboardAgentDetailResponse:
    enforce_rate_limit(
        scope=RateLimitScope.DASHBOARD_READ,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    return _dashboard_service.get_agent_detail(db, agent_id=agent_id)


@router.get(
    "/actions",
    response_model=PaginatedResponse[DashboardActionItem],
    status_code=status.HTTP_200_OK,
)
def list_actions(
    response: Response,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0, le=MAX_PAGE_OFFSET),
    agent_id: UUID | None = Query(default=None),
    action_type: str | None = Query(default=None, max_length=120),
    status_filter: ActionState | None = Query(default=None, alias="status"),
    correlation_id: str | None = Query(default=None, max_length=128),
    created_from: datetime | None = Query(default=None),
    created_to: datetime | None = Query(default=None),
    reviewer: AuthenticatedReviewer = Depends(require_dashboard_reviewer),
    db: Session = Depends(get_db),
) -> PaginatedResponse[DashboardActionItem]:
    enforce_rate_limit(
        scope=RateLimitScope.DASHBOARD_READ,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    return _dashboard_service.list_actions(
        db,
        limit=limit,
        offset=offset,
        agent_id=agent_id,
        action_type=action_type,
        status=status_filter,
        correlation_id=correlation_id,
        created_from=created_from,
        created_to=created_to,
    )


@router.get(
    "/actions/{action_id}",
    response_model=DashboardActionDetailResponse,
    status_code=status.HTTP_200_OK,
)
def get_action_detail(
    action_id: UUID,
    response: Response,
    reviewer: AuthenticatedReviewer = Depends(require_dashboard_reviewer),
    db: Session = Depends(get_db),
) -> DashboardActionDetailResponse:
    enforce_rate_limit(
        scope=RateLimitScope.DASHBOARD_READ,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    return _dashboard_service.get_action_detail(db, action_id=action_id)


@router.get(
    "/approvals",
    response_model=PaginatedResponse[DashboardApprovalItem],
    status_code=status.HTTP_200_OK,
)
def list_approvals(
    response: Response,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0, le=MAX_PAGE_OFFSET),
    status_filter: ApprovalStatus | None = Query(default=None, alias="status"),
    action_id: UUID | None = Query(default=None),
    created_from: datetime | None = Query(default=None),
    created_to: datetime | None = Query(default=None),
    reviewer: AuthenticatedReviewer = Depends(require_dashboard_reviewer),
    db: Session = Depends(get_db),
) -> PaginatedResponse[DashboardApprovalItem]:
    enforce_rate_limit(
        scope=RateLimitScope.DASHBOARD_READ,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    return _dashboard_service.list_approvals(
        db,
        limit=limit,
        offset=offset,
        status=status_filter,
        action_id=action_id,
        created_from=created_from,
        created_to=created_to,
    )


@router.get(
    "/executions",
    response_model=PaginatedResponse[DashboardExecutionSummary],
    status_code=status.HTTP_200_OK,
)
def list_executions(
    response: Response,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0, le=MAX_PAGE_OFFSET),
    status_filter: ExecutionState | None = Query(default=None, alias="status"),
    agent_id: UUID | None = Query(default=None),
    action_id: UUID | None = Query(default=None),
    created_from: datetime | None = Query(default=None),
    created_to: datetime | None = Query(default=None),
    reviewer: AuthenticatedReviewer = Depends(require_dashboard_reviewer),
    db: Session = Depends(get_db),
) -> PaginatedResponse[DashboardExecutionSummary]:
    enforce_rate_limit(
        scope=RateLimitScope.DASHBOARD_READ,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    return _dashboard_service.list_executions(
        db,
        limit=limit,
        offset=offset,
        status=status_filter,
        agent_id=agent_id,
        action_id=action_id,
        created_from=created_from,
        created_to=created_to,
    )


@router.get(
    "/executions/{execution_id}",
    response_model=DashboardExecutionDetailResponse,
    status_code=status.HTTP_200_OK,
)
def get_execution_detail(
    execution_id: UUID,
    response: Response,
    reviewer: AuthenticatedReviewer = Depends(require_dashboard_reviewer),
    db: Session = Depends(get_db),
) -> DashboardExecutionDetailResponse:
    enforce_rate_limit(
        scope=RateLimitScope.DASHBOARD_READ,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    return _dashboard_service.get_execution_detail(db, execution_id=execution_id)


@router.get(
    "/executions/{execution_id}/diagnosis",
    response_model=DashboardDiagnosisResponse,
    status_code=status.HTTP_200_OK,
)
def get_execution_diagnosis(
    execution_id: UUID,
    response: Response,
    reviewer: AuthenticatedReviewer = Depends(require_dashboard_reviewer),
    db: Session = Depends(get_db),
) -> DashboardDiagnosisResponse:
    enforce_rate_limit(
        scope=RateLimitScope.DASHBOARD_READ,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    return _dashboard_service.get_execution_diagnosis(db, execution_id=execution_id)


@router.get(
    "/recovery-decisions",
    response_model=PaginatedResponse[DashboardRecoveryDecisionItem],
    status_code=status.HTTP_200_OK,
)
def list_recovery_decisions(
    response: Response,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0, le=MAX_PAGE_OFFSET),
    recovery_action: RecoveryAction | None = Query(default=None),
    status_filter: RecoveryDecisionStatus | None = Query(default=None, alias="status"),
    execution_id: UUID | None = Query(default=None),
    created_from: datetime | None = Query(default=None),
    created_to: datetime | None = Query(default=None),
    reviewer: AuthenticatedReviewer = Depends(require_dashboard_reviewer),
    db: Session = Depends(get_db),
) -> PaginatedResponse[DashboardRecoveryDecisionItem]:
    enforce_rate_limit(
        scope=RateLimitScope.DASHBOARD_READ,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    return _dashboard_service.list_recovery_decisions(
        db,
        limit=limit,
        offset=offset,
        recovery_action=recovery_action,
        status=status_filter,
        execution_id=execution_id,
        created_from=created_from,
        created_to=created_to,
    )


@router.get(
    "/recovery-decisions/{decision_id}",
    response_model=DashboardRecoveryDecisionDetailResponse,
    status_code=status.HTTP_200_OK,
)
def get_recovery_decision_detail(
    decision_id: UUID,
    response: Response,
    reviewer: AuthenticatedReviewer = Depends(require_dashboard_reviewer),
    db: Session = Depends(get_db),
) -> DashboardRecoveryDecisionDetailResponse:
    enforce_rate_limit(
        scope=RateLimitScope.DASHBOARD_READ,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    return _dashboard_service.get_recovery_decision_detail(db, decision_id=decision_id)


@router.get(
    "/audit-events",
    response_model=PaginatedResponse[DashboardAuditEventItem],
    status_code=status.HTTP_200_OK,
)
def list_audit_events(
    response: Response,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0, le=MAX_PAGE_OFFSET),
    event_type: str | None = Query(default=None, max_length=120),
    actor_type: AuditActorType | None = Query(default=None),
    action_id: UUID | None = Query(default=None),
    execution_id: UUID | None = Query(default=None),
    created_from: datetime | None = Query(default=None),
    created_to: datetime | None = Query(default=None),
    reviewer: AuthenticatedReviewer = Depends(require_audit_reader),
    db: Session = Depends(get_db),
) -> PaginatedResponse[DashboardAuditEventItem]:
    enforce_rate_limit(
        scope=RateLimitScope.DASHBOARD_AUDIT_READ,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    return _dashboard_service.list_audit_events(
        db,
        limit=limit,
        offset=offset,
        event_type=event_type,
        actor_type=actor_type,
        action_id=action_id,
        execution_id=execution_id,
        created_from=created_from,
        created_to=created_to,
    )
