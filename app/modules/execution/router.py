"""FastAPI router for AgentGuard's Week 4 Step 4B Execution Controller endpoints.

All route handlers are synchronous ``def`` so FastAPI/Starlette dispatches both synchronous
SQLAlchemy 2.0 sessions and synchronous adapter calls inside the worker threadpool without
blocking the asyncio event loop.
"""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.pagination import MAX_PAGE_OFFSET
from app.core.rate_limit.dependencies import enforce_rate_limit
from app.core.rate_limit.policies import RateLimitScope
from app.core.rbac import Permission
from app.db.session import get_db
from app.modules.approvals.dependencies import (
    AuthenticatedReviewer,
    require_permission,
)
from app.modules.execution.adapters.registry import build_adapter_registry
from app.modules.execution.reconciliation import (
    DEFAULT_RECONCILE_SWEEP_LIMIT,
    MAX_RECONCILE_SWEEP_LIMIT,
    ReconciliationService,
)
from app.modules.execution.recovery import (
    DEFAULT_STALE_SWEEP_LIMIT,
    MAX_STALE_SWEEP_LIMIT,
    StaleAttemptDetector,
)
from app.modules.execution.schemas import (
    ExecutionAttemptListResponse,
    ExecutionListResponse,
    ExecutionResponse,
    ReconcileSweepResponse,
    ReconciliationResponse,
    StaleSweepResponse,
    VerificationResponse,
)
from app.modules.execution.service import (
    DEFAULT_EXECUTION_LIST_LIMIT,
    MAX_EXECUTION_LIST_LIMIT,
    ExecutionService,
)
from app.modules.execution.verification import OutcomeVerificationService
from app.modules.gateway.dependencies import (
    AuthenticatedAgent,
    get_authenticated_agent,
    resolve_correlation_id,
)

router = APIRouter(prefix="/api/v1", tags=["Execution"])

# Optional module-level overrides (used by tests); defaults resolve dynamically from settings
# via ``build_adapter_registry(get_settings())`` so API and worker always share identical adapters.
_execution_service: ExecutionService | None = None
_verification_service: OutcomeVerificationService | None = None
_stale_detector: StaleAttemptDetector | None = None
_reconciliation_service: ReconciliationService | None = None


def _get_execution_service() -> ExecutionService:
    if _execution_service is not None:
        return _execution_service
    settings = get_settings()
    return ExecutionService(adapter_registry=build_adapter_registry(settings), settings=settings)


def _get_verification_service() -> OutcomeVerificationService:
    if _verification_service is not None:
        return _verification_service
    settings = get_settings()
    return OutcomeVerificationService(
        adapter_registry=build_adapter_registry(settings),
        settings=settings,
    )


def _get_stale_detector() -> StaleAttemptDetector:
    if _stale_detector is not None:
        return _stale_detector
    return StaleAttemptDetector(settings=get_settings())


def _get_reconciliation_service() -> ReconciliationService:
    if _reconciliation_service is not None:
        return _reconciliation_service
    settings = get_settings()
    return ReconciliationService(
        adapter_registry=build_adapter_registry(settings),
        settings=settings,
    )


@router.post(
    "/actions/{action_id}/execute",
    response_model=ExecutionResponse,
    status_code=status.HTTP_200_OK,
)
def execute_action(
    action_id: UUID,
    response: Response,
    auth: AuthenticatedAgent = Depends(get_authenticated_agent),
    _correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> ExecutionResponse:
    """Execute an APPROVED action owned by the authenticated agent, or replay its Execution."""
    enforce_rate_limit(
        scope=RateLimitScope.EXECUTION_EXECUTE,
        identity=f"agent:{auth.agent.id}",
        response=response,
    )
    outcome = _get_execution_service().execute_action(db, agent=auth.agent, action_id=action_id)
    response.headers["X-Correlation-ID"] = outcome.response.correlation_id
    if outcome.is_replay:
        response.headers["Idempotent-Replay"] = "true"
    return outcome.response


@router.get(
    "/actions/{action_id}/execution",
    response_model=ExecutionResponse,
    status_code=status.HTTP_200_OK,
)
def get_execution(
    action_id: UUID,
    response: Response,
    auth: AuthenticatedAgent = Depends(get_authenticated_agent),
    _correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> ExecutionResponse:
    """Retrieve the single logical Execution for an owning agent's action."""
    enforce_rate_limit(
        scope=RateLimitScope.AGENT_READ,
        identity=f"agent:{auth.agent.id}",
        response=response,
    )
    result = _get_execution_service().get_execution(db, agent=auth.agent, action_id=action_id)
    response.headers["X-Correlation-ID"] = result.correlation_id
    return result


@router.get(
    "/actions/{action_id}/execution/attempts",
    response_model=ExecutionAttemptListResponse,
    status_code=status.HTTP_200_OK,
)
def list_execution_attempts(
    action_id: UUID,
    response: Response,
    auth: AuthenticatedAgent = Depends(get_authenticated_agent),
    correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> ExecutionAttemptListResponse:
    """List immutable ExecutionAttempt records for an owning agent's action."""
    enforce_rate_limit(
        scope=RateLimitScope.AGENT_READ,
        identity=f"agent:{auth.agent.id}",
        response=response,
    )
    result = _get_execution_service().list_attempts(db, agent=auth.agent, action_id=action_id)
    response.headers["X-Correlation-ID"] = correlation_id
    return result


@router.get(
    "/executions",
    response_model=ExecutionListResponse,
    status_code=status.HTTP_200_OK,
)
def list_executions(
    response: Response,
    limit: int = Query(default=DEFAULT_EXECUTION_LIST_LIMIT, ge=1, le=MAX_EXECUTION_LIST_LIMIT),
    offset: int = Query(default=0, ge=0, le=MAX_PAGE_OFFSET),
    auth: AuthenticatedAgent = Depends(get_authenticated_agent),
    correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> ExecutionListResponse:
    """List paginated logical Executions owned by the authenticated agent."""
    enforce_rate_limit(
        scope=RateLimitScope.AGENT_READ,
        identity=f"agent:{auth.agent.id}",
        response=response,
    )
    result = _get_execution_service().list_executions(
        db,
        agent=auth.agent,
        limit=limit,
        offset=offset,
    )
    response.headers["X-Correlation-ID"] = correlation_id
    return result


# ------------------------------------------------------------------
# Operator / Reviewer endpoints (isolated from Agent Bearer auth)
# ------------------------------------------------------------------


@router.post(
    "/executions/sweep-stale",
    response_model=StaleSweepResponse,
    status_code=status.HTTP_200_OK,
)
def sweep_stale_executions(
    response: Response,
    limit: int = Query(default=DEFAULT_STALE_SWEEP_LIMIT, ge=1, le=MAX_STALE_SWEEP_LIMIT),
    reviewer: AuthenticatedReviewer = Depends(require_permission(Permission.EXECUTION_OPERATE)),
    _correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> StaleSweepResponse:
    """Safely mark stale STARTED execution attempts UNKNOWN pending reconciliation."""
    enforce_rate_limit(
        scope=RateLimitScope.RECONCILIATION,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    return _get_stale_detector().sweep_stale(db, limit=limit)


@router.post(
    "/executions/reconcile-unknown",
    response_model=ReconcileSweepResponse,
    status_code=status.HTTP_200_OK,
)
def reconcile_unknown_executions(
    response: Response,
    limit: int = Query(default=DEFAULT_RECONCILE_SWEEP_LIMIT, ge=1, le=MAX_RECONCILE_SWEEP_LIMIT),
    reviewer: AuthenticatedReviewer = Depends(require_permission(Permission.EXECUTION_OPERATE)),
    _correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> ReconcileSweepResponse:
    """Run bounded reconciliation over UNKNOWN and expired RECONCILING executions."""
    enforce_rate_limit(
        scope=RateLimitScope.RECONCILIATION,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    return _get_reconciliation_service().reconcile_unknown(db, limit=limit)


@router.post(
    "/executions/{execution_id}/verify",
    response_model=VerificationResponse,
    status_code=status.HTTP_200_OK,
)
def verify_execution(
    execution_id: UUID,
    response: Response,
    reviewer: AuthenticatedReviewer = Depends(require_permission(Permission.EXECUTION_OPERATE)),
    _correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> VerificationResponse:
    """Trigger post-execution downstream verification for a SUCCEEDED execution."""
    enforce_rate_limit(
        scope=RateLimitScope.REVIEWER_VERIFY,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    return _get_verification_service().verify_execution(db, execution_id=execution_id)


@router.post(
    "/executions/{execution_id}/reconcile",
    response_model=ReconciliationResponse,
    status_code=status.HTTP_200_OK,
)
def reconcile_execution(
    execution_id: UUID,
    response: Response,
    reviewer: AuthenticatedReviewer = Depends(require_permission(Permission.EXECUTION_OPERATE)),
    _correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> ReconciliationResponse:
    """Trigger one lease-protected reconciliation cycle for an UNKNOWN execution."""
    enforce_rate_limit(
        scope=RateLimitScope.RECONCILIATION,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    return _get_reconciliation_service().reconcile_execution(db, execution_id=execution_id)
