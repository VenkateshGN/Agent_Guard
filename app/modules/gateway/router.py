"""FastAPI router for AgentGuard's /api/v1 Agent Integration Gateway endpoints."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Request, Response, status
from sqlalchemy.orm import Session

from app.core.enums import ActionState
from app.core.exceptions import RequestValidationError
from app.core.pagination import MAX_PAGE_OFFSET
from app.core.rate_limit.dependencies import enforce_rate_limit
from app.core.rate_limit.policies import RateLimitScope, is_sensitive_action_type
from app.db.session import get_db
from app.modules.gateway.dependencies import (
    AuthenticatedAgent,
    get_authenticated_agent,
    resolve_correlation_id,
)
from app.modules.gateway.schemas import (
    ACTION_TYPE_PATTERN,
    ActionDetailResponse,
    ActionListResponse,
    ActionResponse,
    ActionSubmitRequest,
    ActionSummaryResponse,
    AgentIdentityResponse,
    APIKeySummary,
    validate_correlation_id,
    validate_idempotency_key,
)
from app.modules.gateway.service import GatewayService

router = APIRouter(prefix="/api/v1", tags=["Gateway"])

_gateway_service = GatewayService()


@router.get(
    "/agents/me",
    response_model=AgentIdentityResponse,
    status_code=status.HTTP_200_OK,
)
def get_current_agent(
    response: Response,
    auth: AuthenticatedAgent = Depends(get_authenticated_agent),
    correlation_id: str = Depends(resolve_correlation_id),
) -> AgentIdentityResponse:
    """Return safe public identity info for the authenticated agent and active API key."""
    enforce_rate_limit(
        scope=RateLimitScope.AGENT_READ,
        identity=f"agent:{auth.agent.id}",
        response=response,
    )
    response.headers["X-Correlation-ID"] = correlation_id
    return AgentIdentityResponse(
        id=auth.agent.id,
        name=auth.agent.name,
        description=auth.agent.description,
        environment=auth.agent.environment,
        status=auth.agent.status,
        api_key=APIKeySummary.model_validate(auth.api_key),
        created_at=auth.agent.created_at,
    )


@router.post(
    "/actions",
    response_model=ActionResponse,
    status_code=status.HTTP_201_CREATED,
)
def submit_action(
    request: Request,
    payload: ActionSubmitRequest,
    response: Response,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    auth: AuthenticatedAgent = Depends(get_authenticated_agent),
    correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> ActionResponse:
    """Submit an AI agent action request for intake (does not execute external systems)."""
    submit_scope = (
        RateLimitScope.AGENT_SENSITIVE_SUBMIT
        if is_sensitive_action_type(payload.action_type)
        else RateLimitScope.AGENT_SUBMIT
    )
    enforce_rate_limit(
        scope=submit_scope,
        identity=f"agent:{auth.agent.id}",
        response=response,
    )
    header_values = request.headers.getlist("idempotency-key")
    if len(header_values) > 1:
        raise RequestValidationError(
            "Multiple Idempotency-Key headers are not allowed.",
            code="VALIDATION_ERROR",
        )
    raw_idempotency_key = header_values[0] if header_values else idempotency_key
    try:
        validated_key = validate_idempotency_key(raw_idempotency_key)
    except ValueError as exc:
        raise RequestValidationError(str(exc), code="VALIDATION_ERROR") from exc

    result = _gateway_service.submit_action(
        db,
        agent=auth.agent,
        payload=payload,
        idempotency_key=validated_key,
        correlation_id=correlation_id,
    )
    action = result.action

    # Keep X-Correlation-ID header and body consistent (original ID on idempotent replay).
    response.headers["X-Correlation-ID"] = action.correlation_id
    if result.is_replay:
        response.status_code = status.HTTP_200_OK
        response.headers["Idempotent-Replay"] = "true"
    else:
        response.status_code = status.HTTP_201_CREATED

    return ActionResponse(
        id=action.id,
        agent_id=action.agent_id,
        action_type=action.action_type,
        name=action.name,
        description=action.description,
        requested_payload=action.requested_payload,
        context=action.context,
        idempotency_key=action.idempotency_key,
        status=action.status,
        correlation_id=action.correlation_id,
        idempotent_replay=result.is_replay,
        created_at=action.created_at,
        updated_at=action.updated_at,
    )


@router.get(
    "/actions/{action_id}",
    response_model=ActionDetailResponse,
    status_code=status.HTTP_200_OK,
)
def get_action(
    action_id: UUID,
    response: Response,
    auth: AuthenticatedAgent = Depends(get_authenticated_agent),
    correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> ActionDetailResponse:
    """Return a single action belonging to the authenticated agent (404 otherwise)."""
    enforce_rate_limit(
        scope=RateLimitScope.AGENT_READ,
        identity=f"agent:{auth.agent.id}",
        response=response,
    )
    action = _gateway_service.get_action(db, agent=auth.agent, action_id=action_id)
    response.headers["X-Correlation-ID"] = correlation_id
    return ActionDetailResponse.model_validate(action)


@router.get(
    "/actions",
    response_model=ActionListResponse,
    status_code=status.HTTP_200_OK,
)
def list_actions(
    response: Response,
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=MAX_PAGE_OFFSET),
    status_filter: ActionState | None = Query(default=None, alias="status"),
    action_type: str | None = Query(default=None, min_length=1, max_length=120),
    correlation_id_filter: str | None = Query(default=None, alias="correlation_id"),
    auth: AuthenticatedAgent = Depends(get_authenticated_agent),
    request_correlation_id: str = Depends(resolve_correlation_id),
    db: Session = Depends(get_db),
) -> ActionListResponse:
    """List paginated actions owned strictly by the authenticated agent."""
    enforce_rate_limit(
        scope=RateLimitScope.AGENT_READ,
        identity=f"agent:{auth.agent.id}",
        response=response,
    )
    if action_type is not None and not ACTION_TYPE_PATTERN.fullmatch(action_type):
        raise RequestValidationError(
            "action_type filter must match ^[a-z][a-z0-9._-]*$.",
            code="VALIDATION_ERROR",
        )
    if correlation_id_filter is not None:
        try:
            correlation_id_filter = validate_correlation_id(correlation_id_filter)
        except ValueError as exc:
            raise RequestValidationError(str(exc), code="VALIDATION_ERROR") from exc

    items, total = _gateway_service.list_actions(
        db,
        agent=auth.agent,
        limit=limit,
        offset=offset,
        status=status_filter,
        action_type=action_type,
        correlation_id=correlation_id_filter,
    )
    response.headers["X-Correlation-ID"] = request_correlation_id
    return ActionListResponse(
        items=[ActionSummaryResponse.model_validate(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )
