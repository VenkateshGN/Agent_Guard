"""Read-only FastAPI endpoint for Week 5 Step 5C Failure Diagnosis Engine.

Supports either Agent Bearer auth (strictly scoped to own executions; 404 on cross-agent)
OR isolated Reviewer auth (``X-Reviewer-Key`` + ``X-Reviewer-ID``). Mixing both schemes in
one request is rejected fail-closed with 401.
"""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.exceptions import AuthorizationError
from app.core.rate_limit.dependencies import enforce_rate_limit
from app.core.rate_limit.policies import RateLimitScope
from app.core.rbac import Permission, has_permission
from app.db.session import get_db
from app.modules.approvals.dependencies import (
    extract_dual_auth_bearer_token,
    get_authenticated_reviewer,
    is_agent_api_key_token,
)
from app.modules.diagnosis.schemas import DiagnosisResult
from app.modules.diagnosis.service import FailureDiagnosisService
from app.modules.gateway.dependencies import get_authenticated_agent, resolve_correlation_id

router = APIRouter(prefix="/api/v1", tags=["Diagnosis"])

_diagnosis_service = FailureDiagnosisService()


@router.get(
    "/executions/{execution_id}/diagnosis",
    response_model=DiagnosisResult,
    status_code=status.HTTP_200_OK,
)
def get_execution_diagnosis(
    execution_id: UUID,
    request: Request,
    response: Response,
    correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> DiagnosisResult:
    """Return a read-only, deterministic failure diagnosis for an execution."""
    mode = get_settings().reviewer_auth_mode
    token = extract_dual_auth_bearer_token(request, mode=mode)

    if token is not None and (is_agent_api_key_token(token) or mode == "legacy_shared_key"):
        auth = get_authenticated_agent(request=request, db=db)
        enforce_rate_limit(
            scope=RateLimitScope.DIAGNOSIS_READ,
            identity=f"agent:{auth.agent.id}",
            response=response,
        )
        result = _diagnosis_service.diagnose_for_agent(
            db,
            agent=auth.agent,
            execution_id=execution_id,
        )
    else:
        reviewer = get_authenticated_reviewer(request)
        if not has_permission(reviewer.roles, Permission.DIAGNOSIS_READ):
            raise AuthorizationError(
                "Insufficient role permissions for this operation.",
                code="INSUFFICIENT_ROLE",
            )
        enforce_rate_limit(
            scope=RateLimitScope.DIAGNOSIS_READ,
            identity=f"reviewer:{reviewer.reviewer_id}",
            response=response,
        )
        result = _diagnosis_service.diagnose_for_reviewer(db, execution_id=execution_id)

    response.headers["X-Correlation-ID"] = correlation_id
    return result
