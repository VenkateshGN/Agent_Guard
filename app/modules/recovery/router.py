"""FastAPI router for Week 5 Step 5E Recovery Decision Service endpoints.

Authorization boundaries:
- ``POST /api/v1/executions/{execution_id}/recovery-decisions``: Agent Bearer auth only (own).
- ``GET`` endpoints: either Agent Bearer auth (own, 404 cross-agent) OR Reviewer auth.
- ``approve`` / ``deny`` / ``cancel`` / ``execute``: isolated Reviewer auth only (Agent Bearer
  rejected with 401 ``INVALID_REVIEWER_CREDENTIALS``; unconfigured fails closed 503).
"""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.enums import RecoveryAction
from app.core.exceptions import AuthenticationError, AuthorizationError
from app.core.rate_limit.dependencies import enforce_rate_limit
from app.core.rate_limit.policies import RateLimitScope
from app.core.rbac import Permission, has_permission
from app.db.session import get_db
from app.modules.approvals.dependencies import (
    AuthenticatedReviewer,
    extract_bearer_token_optional,
    get_authenticated_reviewer,
    is_agent_api_key_token,
    require_permission,
)
from app.modules.execution.adapters.registry import build_adapter_registry
from app.modules.gateway.dependencies import (
    AuthenticatedAgent,
    get_authenticated_agent,
    resolve_correlation_id,
)
from app.modules.recovery.schemas import (
    CreateRecoveryDecisionRequest,
    RecoveryDecisionActionRequest,
    RecoveryDecisionListResponse,
    RecoveryDecisionResponse,
    RecoveryExecutionResponse,
)
from app.modules.recovery.service import RecoveryDecisionService

router = APIRouter(prefix="/api/v1", tags=["Recovery"])

# Optional module-level override (used by tests); default resolves dynamically from settings
# via ``build_adapter_registry(get_settings())`` so API and worker always share identical adapters.
_recovery_service: RecoveryDecisionService | None = None


def _get_recovery_service() -> RecoveryDecisionService:
    if _recovery_service is not None:
        return _recovery_service
    settings = get_settings()
    return RecoveryDecisionService(
        adapter_registry=build_adapter_registry(settings),
        settings=settings,
    )


_NON_SIDE_EFFECT_ACTIONS = frozenset(
    {
        RecoveryAction.RECONCILE.value,
        RecoveryAction.NO_ACTION.value,
        RecoveryAction.ESCALATE.value,
        RecoveryAction.WAIT.value,
        RecoveryAction.COMPENSATE.value,
    }
)


def _resolve_approve_rate_limit_scope(db: Session, decision_id: UUID) -> RateLimitScope:
    """Fail closed when approving RETRY (or unknown/missing) decisions; keep RECONCILE open."""
    action = _get_recovery_service().get_decision_recovery_action(db, decision_id=decision_id)
    if action in _NON_SIDE_EFFECT_ACTIONS:
        return RateLimitScope.REVIEWER_RECOVERY
    return RateLimitScope.REVIEWER_APPROVAL


def _resolve_execute_rate_limit_scope(db: Session, decision_id: UUID) -> RateLimitScope:
    """Keep RECONCILE/non-side-effect decisions open; fail closed on RETRY or unknown."""
    action = _get_recovery_service().get_decision_recovery_action(db, decision_id=decision_id)
    if action == RecoveryAction.RECONCILE.value:
        return RateLimitScope.RECONCILIATION
    if action in _NON_SIDE_EFFECT_ACTIONS:
        return RateLimitScope.REVIEWER_RECOVERY
    return RateLimitScope.REVIEWER_RECOVERY_EXECUTE


@router.post(
    "/executions/{execution_id}/recovery-decisions",
    response_model=RecoveryDecisionResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_recovery_decision(
    execution_id: UUID,
    response: Response,
    payload: CreateRecoveryDecisionRequest | None = None,
    auth: AuthenticatedAgent = Depends(get_authenticated_agent),
    correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> RecoveryDecisionResponse:
    """Evaluate persisted evidence and create a RecoveryDecision (never executes recovery)."""
    enforce_rate_limit(
        scope=RateLimitScope.REVIEWER_RECOVERY,
        identity=f"agent:{auth.agent.id}",
        response=response,
    )
    result = _get_recovery_service().create_decision(
        db,
        agent=auth.agent,
        execution_id=execution_id,
        requested_action=payload.recovery_action if payload is not None else None,
    )
    response.headers["X-Correlation-ID"] = correlation_id
    return result


@router.get(
    "/executions/{execution_id}/recovery-decisions",
    response_model=RecoveryDecisionListResponse,
    status_code=status.HTTP_200_OK,
)
def list_recovery_decisions(
    execution_id: UUID,
    request: Request,
    response: Response,
    correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> RecoveryDecisionListResponse:
    """List sanitized RecoveryDecisions for an execution (agent-own or reviewer)."""
    has_auth = bool(request.headers.getlist("authorization"))
    has_legacy_key = bool(request.headers.getlist("x-reviewer-key"))
    has_legacy_id = bool(request.headers.getlist("x-reviewer-id"))
    has_rev = has_legacy_key or has_legacy_id
    mode = get_settings().reviewer_auth_mode

    if has_auth and has_legacy_key:
        raise AuthenticationError(
            "Provide either Bearer authentication or reviewer key headers, not both.",
            code="AMBIGUOUS_AUTH_HEADERS",
        )
    if has_auth and has_legacy_id and mode != "oidc":
        raise AuthenticationError(
            "Provide either agent Bearer authentication or reviewer authentication, not both.",
            code="AMBIGUOUS_AUTH_HEADERS",
        )

    if has_auth:
        token = extract_bearer_token_optional(request)
        assert token is not None
        if is_agent_api_key_token(token) or mode == "legacy_shared_key":
            auth = get_authenticated_agent(request=request, db=db)
            result = _get_recovery_service().list_decisions_for_agent(
                db,
                agent=auth.agent,
                execution_id=execution_id,
            )
        else:
            reviewer = get_authenticated_reviewer(request)
            if not has_permission(reviewer.roles, Permission.RECOVERY_READ):
                raise AuthorizationError(
                    "Insufficient role permissions for this operation.",
                    code="INSUFFICIENT_ROLE",
                )
            result = _get_recovery_service().list_decisions_for_reviewer(
                db, execution_id=execution_id
            )
    elif has_rev:
        reviewer = get_authenticated_reviewer(request)
        if not has_permission(reviewer.roles, Permission.RECOVERY_READ):
            raise AuthorizationError(
                "Insufficient role permissions for this operation.",
                code="INSUFFICIENT_ROLE",
            )
        result = _get_recovery_service().list_decisions_for_reviewer(db, execution_id=execution_id)
    else:
        raise AuthenticationError(
            "Authentication credentials are required.",
            code="AUTHENTICATION_REQUIRED",
        )
    response.headers["X-Correlation-ID"] = correlation_id
    return result


@router.get(
    "/recovery-decisions/{decision_id}",
    response_model=RecoveryDecisionResponse,
    status_code=status.HTTP_200_OK,
)
def get_recovery_decision(
    decision_id: UUID,
    request: Request,
    response: Response,
    correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> RecoveryDecisionResponse:
    """Retrieve one sanitized RecoveryDecision (agent-own or reviewer)."""
    has_auth = bool(request.headers.getlist("authorization"))
    has_legacy_key = bool(request.headers.getlist("x-reviewer-key"))
    has_legacy_id = bool(request.headers.getlist("x-reviewer-id"))
    has_rev = has_legacy_key or has_legacy_id
    mode = get_settings().reviewer_auth_mode

    if has_auth and has_legacy_key:
        raise AuthenticationError(
            "Provide either Bearer authentication or reviewer key headers, not both.",
            code="AMBIGUOUS_AUTH_HEADERS",
        )
    if has_auth and has_legacy_id and mode != "oidc":
        raise AuthenticationError(
            "Provide either agent Bearer authentication or reviewer authentication, not both.",
            code="AMBIGUOUS_AUTH_HEADERS",
        )

    if has_auth:
        token = extract_bearer_token_optional(request)
        assert token is not None
        if is_agent_api_key_token(token) or mode == "legacy_shared_key":
            auth = get_authenticated_agent(request=request, db=db)
            result = _get_recovery_service().get_decision_for_agent(
                db,
                agent=auth.agent,
                decision_id=decision_id,
            )
        else:
            reviewer = get_authenticated_reviewer(request)
            if not has_permission(reviewer.roles, Permission.RECOVERY_READ):
                raise AuthorizationError(
                    "Insufficient role permissions for this operation.",
                    code="INSUFFICIENT_ROLE",
                )
            result = _get_recovery_service().get_decision_for_reviewer(db, decision_id=decision_id)
    elif has_rev:
        reviewer = get_authenticated_reviewer(request)
        if not has_permission(reviewer.roles, Permission.RECOVERY_READ):
            raise AuthorizationError(
                "Insufficient role permissions for this operation.",
                code="INSUFFICIENT_ROLE",
            )
        result = _get_recovery_service().get_decision_for_reviewer(db, decision_id=decision_id)
    else:
        raise AuthenticationError(
            "Authentication credentials are required.",
            code="AUTHENTICATION_REQUIRED",
        )
    response.headers["X-Correlation-ID"] = correlation_id
    return result


@router.post(
    "/recovery-decisions/{decision_id}/approve",
    response_model=RecoveryDecisionResponse,
    status_code=status.HTTP_200_OK,
)
def approve_recovery_decision(
    decision_id: UUID,
    response: Response,
    _payload: RecoveryDecisionActionRequest | None = None,
    reviewer: AuthenticatedReviewer = Depends(require_permission(Permission.RECOVERY_DECIDE)),
    correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> RecoveryDecisionResponse:
    """Reviewer-only approval of a PENDING recovery decision."""
    enforce_rate_limit(
        scope=_resolve_approve_rate_limit_scope(db, decision_id),
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    result = _get_recovery_service().approve_decision(
        db, reviewer=reviewer, decision_id=decision_id
    )
    response.headers["X-Correlation-ID"] = correlation_id
    return result


@router.post(
    "/recovery-decisions/{decision_id}/deny",
    response_model=RecoveryDecisionResponse,
    status_code=status.HTTP_200_OK,
)
def deny_recovery_decision(
    decision_id: UUID,
    response: Response,
    _payload: RecoveryDecisionActionRequest | None = None,
    reviewer: AuthenticatedReviewer = Depends(require_permission(Permission.RECOVERY_DECIDE)),
    correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> RecoveryDecisionResponse:
    """Reviewer-only denial of a PENDING recovery decision."""
    enforce_rate_limit(
        scope=RateLimitScope.REVIEWER_RECOVERY,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    result = _get_recovery_service().deny_decision(db, reviewer=reviewer, decision_id=decision_id)
    response.headers["X-Correlation-ID"] = correlation_id
    return result


@router.post(
    "/recovery-decisions/{decision_id}/cancel",
    response_model=RecoveryDecisionResponse,
    status_code=status.HTTP_200_OK,
)
def cancel_recovery_decision(
    decision_id: UUID,
    response: Response,
    _payload: RecoveryDecisionActionRequest | None = None,
    reviewer: AuthenticatedReviewer = Depends(require_permission(Permission.RECOVERY_DECIDE)),
    correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> RecoveryDecisionResponse:
    """Reviewer-only cancellation of a PENDING or APPROVED recovery decision."""
    enforce_rate_limit(
        scope=RateLimitScope.REVIEWER_RECOVERY,
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    result = _get_recovery_service().cancel_decision(db, reviewer=reviewer, decision_id=decision_id)
    response.headers["X-Correlation-ID"] = correlation_id
    return result


@router.post(
    "/recovery-decisions/{decision_id}/execute",
    response_model=RecoveryExecutionResponse,
    status_code=status.HTTP_200_OK,
)
def execute_recovery_decision(
    decision_id: UUID,
    response: Response,
    reviewer: AuthenticatedReviewer = Depends(require_permission(Permission.RECOVERY_EXECUTE)),
    correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> RecoveryExecutionResponse:
    """Reviewer-only execution of an APPROVED recovery decision."""
    enforce_rate_limit(
        scope=_resolve_execute_rate_limit_scope(db, decision_id),
        identity=f"reviewer:{reviewer.reviewer_id}",
        response=response,
    )
    result = _get_recovery_service().execute_decision(
        db, reviewer=reviewer, decision_id=decision_id
    )
    response.headers["X-Correlation-ID"] = correlation_id
    return result
