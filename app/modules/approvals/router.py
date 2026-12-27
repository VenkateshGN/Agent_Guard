"""FastAPI router for AgentGuard's Week 3 Step 3F Human Approval Manager endpoints."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.core.pagination import MAX_PAGE_OFFSET
from app.core.rate_limit.dependencies import enforce_rate_limit
from app.core.rate_limit.policies import RateLimitScope
from app.core.rbac import Permission
from app.db.session import get_db
from app.modules.approvals.dependencies import (
    AuthenticatedReviewer,
    require_permission,
)
from app.modules.approvals.schemas import (
    ApprovalDecisionResponse,
    ApproveActionRequest,
    ExpireApprovalsResponse,
    PendingApprovalListResponse,
    RejectActionRequest,
)
from app.modules.approvals.service import (
    DEFAULT_EXPIRE_BATCH_SIZE,
    DEFAULT_PENDING_LIMIT,
    MAX_EXPIRE_BATCH_SIZE,
    MAX_PENDING_LIMIT,
    ApprovalService,
)
from app.modules.gateway.dependencies import resolve_correlation_id

router = APIRouter(prefix="/api/v1/approvals", tags=["Approvals"])

_approval_service = ApprovalService()


@router.get(
    "/pending",
    response_model=PendingApprovalListResponse,
    status_code=status.HTTP_200_OK,
)
def list_pending_approvals(
    response: Response,
    limit: int = Query(default=DEFAULT_PENDING_LIMIT, ge=1, le=MAX_PENDING_LIMIT),
    offset: int = Query(default=0, ge=0, le=MAX_PAGE_OFFSET),
    reviewer: AuthenticatedReviewer = Depends(require_permission(Permission.APPROVAL_READ)),
    _correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> PendingApprovalListResponse:
    """List active, non-expired PENDING approvals with safe action and risk summaries."""
    enforce_rate_limit(
        scope=RateLimitScope.DASHBOARD_READ,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    return _approval_service.list_pending(db, limit=limit, offset=offset)


@router.post(
    "/{approval_id}/approve",
    response_model=ApprovalDecisionResponse,
    status_code=status.HTTP_200_OK,
)
def approve_action(
    approval_id: UUID,
    response: Response,
    payload: ApproveActionRequest | None = None,
    reviewer: AuthenticatedReviewer = Depends(require_permission(Permission.APPROVAL_DECIDE)),
    _correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> ApprovalDecisionResponse:
    """Approve a non-expired PENDING approval using the authenticated reviewer identity."""
    enforce_rate_limit(
        scope=RateLimitScope.REVIEWER_APPROVAL,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    return _approval_service.approve(
        db,
        approval_id=approval_id,
        reviewer=reviewer,
        comment=payload.comment if payload is not None else None,
    )


@router.post(
    "/{approval_id}/reject",
    response_model=ApprovalDecisionResponse,
    status_code=status.HTTP_200_OK,
)
def reject_action(
    approval_id: UUID,
    payload: RejectActionRequest,
    response: Response,
    reviewer: AuthenticatedReviewer = Depends(require_permission(Permission.APPROVAL_DECIDE)),
    _correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> ApprovalDecisionResponse:
    """Reject a non-expired PENDING approval with a validated rejection reason."""
    enforce_rate_limit(
        scope=RateLimitScope.REVIEWER_APPROVAL,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    return _approval_service.reject(
        db,
        approval_id=approval_id,
        reviewer=reviewer,
        reason=payload.reason,
    )


@router.post(
    "/expire",
    response_model=ExpireApprovalsResponse,
    status_code=status.HTTP_200_OK,
)
def expire_overdue_approvals(
    response: Response,
    limit: int = Query(default=DEFAULT_EXPIRE_BATCH_SIZE, ge=1, le=MAX_EXPIRE_BATCH_SIZE),
    reviewer: AuthenticatedReviewer = Depends(require_permission(Permission.APPROVAL_EXPIRE)),
    _correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> ExpireApprovalsResponse:
    """Explicitly expire up to ``limit`` overdue PENDING approvals."""
    enforce_rate_limit(
        scope=RateLimitScope.REVIEWER_APPROVAL,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    return _approval_service.expire_overdue(db, limit=limit)
