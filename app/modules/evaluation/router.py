"""FastAPI router for AgentGuard's Week 3 Step 3E evaluation endpoints."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Response, status
from sqlalchemy.orm import Session

from app.core.rate_limit.dependencies import enforce_rate_limit
from app.core.rate_limit.policies import RateLimitScope
from app.db.session import get_db
from app.modules.evaluation.schemas import (
    EvaluationResponse,
    RiskAssessmentHistoryItem,
    RiskAssessmentListResponse,
)
from app.modules.evaluation.service import EvaluationService
from app.modules.gateway.dependencies import (
    AuthenticatedAgent,
    get_authenticated_agent,
    resolve_correlation_id,
)

router = APIRouter(prefix="/api/v1", tags=["Evaluation"])

_evaluation_service = EvaluationService()


@router.post(
    "/actions/{action_id}/evaluate",
    response_model=EvaluationResponse,
    status_code=status.HTTP_200_OK,
)
def evaluate_action(
    action_id: UUID,
    response: Response,
    auth: AuthenticatedAgent = Depends(get_authenticated_agent),
    _correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> EvaluationResponse:
    """Run Safety -> Policy -> Risk evaluation on an owning agent's RECEIVED action."""
    enforce_rate_limit(
        scope=RateLimitScope.AGENT_SUBMIT,
        identity=f"agent:{auth.agent.id}",
        response=response,
    )
    outcome = _evaluation_service.evaluate_action(db, agent=auth.agent, action_id=action_id)
    response.headers["X-Correlation-ID"] = outcome.response.correlation_id
    if outcome.is_replay:
        response.headers["Idempotent-Replay"] = "true"
    return outcome.response


@router.get(
    "/actions/{action_id}/evaluation",
    response_model=EvaluationResponse,
    status_code=status.HTTP_200_OK,
)
def get_evaluation(
    action_id: UUID,
    response: Response,
    auth: AuthenticatedAgent = Depends(get_authenticated_agent),
    _correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> EvaluationResponse:
    """Return safe persisted evaluation summary for an owning agent's action."""
    enforce_rate_limit(
        scope=RateLimitScope.AGENT_READ,
        identity=f"agent:{auth.agent.id}",
        response=response,
    )
    result = _evaluation_service.get_evaluation(db, agent=auth.agent, action_id=action_id)
    response.headers["X-Correlation-ID"] = result.correlation_id
    return result


@router.get(
    "/actions/{action_id}/risk-assessments",
    response_model=RiskAssessmentListResponse,
    status_code=status.HTTP_200_OK,
)
def list_risk_assessments(
    action_id: UUID,
    response: Response,
    auth: AuthenticatedAgent = Depends(get_authenticated_agent),
    correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> RiskAssessmentListResponse:
    """List historical RiskAssessments for an owning agent's action."""
    enforce_rate_limit(
        scope=RateLimitScope.AGENT_READ,
        identity=f"agent:{auth.agent.id}",
        response=response,
    )
    rows = _evaluation_service.list_risk_assessments(db, agent=auth.agent, action_id=action_id)
    response.headers["X-Correlation-ID"] = correlation_id
    return RiskAssessmentListResponse(
        action_id=action_id,
        items=[RiskAssessmentHistoryItem.model_validate(row) for row in rows],
    )
