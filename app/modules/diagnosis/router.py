"""Read-only FastAPI endpoint for Week 5 Step 5C Failure Diagnosis Engine.

Supports either Agent Bearer auth (strictly scoped to own executions; 404 on cross-agent)
OR isolated Reviewer auth (``X-Reviewer-Key`` + ``X-Reviewer-ID``). Mixing both schemes in
one request is rejected fail-closed with 401.
"""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from app.core.exceptions import AuthenticationError
from app.db.session import get_db
from app.modules.approvals.dependencies import get_authenticated_reviewer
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
    has_auth_header = bool(request.headers.getlist("authorization"))
    has_reviewer_headers = bool(
        request.headers.getlist("x-reviewer-key") or request.headers.getlist("x-reviewer-id")
    )

    if has_auth_header and has_reviewer_headers:
        raise AuthenticationError(
            "Provide either agent Bearer authentication or reviewer authentication, not both.",
            code="AMBIGUOUS_AUTH_HEADERS",
        )

    if has_reviewer_headers:
        get_authenticated_reviewer(request)
        result = _diagnosis_service.diagnose_for_reviewer(db, execution_id=execution_id)
    elif has_auth_header:
        auth = get_authenticated_agent(request=request, db=db)
        result = _diagnosis_service.diagnose_for_agent(
            db,
            agent=auth.agent,
            execution_id=execution_id,
        )
    else:
        raise AuthenticationError(
            "Authentication credentials are required.",
            code="AUTHENTICATION_REQUIRED",
        )

    response.headers["X-Correlation-ID"] = correlation_id
    return result
