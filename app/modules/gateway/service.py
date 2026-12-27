"""Service layer for the Agent Integration Gateway (idempotency, scoping, atomic audit)."""

from __future__ import annotations

import math
from dataclasses import dataclass
from decimal import Decimal
from typing import Any
from uuid import UUID

from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.enums import ActionState, AuditActorType
from app.core.exceptions import (
    IdempotencyConflictError,
    InternalServerError,
    ResourceNotFoundError,
)
from app.core.logging import get_logger
from app.core.pagination import validate_page_offset
from app.db.models.action_request import ActionRequest
from app.db.models.agent import Agent
from app.modules.audit.repository import AuditRepository
from app.modules.gateway.repository import GatewayRepository
from app.modules.gateway.schemas import ActionSubmitRequest

logger = get_logger(__name__)

_IDEMPOTENCY_CONSTRAINT_NAME = "uq_action_requests_agent_idempotency"


@dataclass(frozen=True, slots=True)
class SubmitActionResult:
    """Outcome of submitting an action request through the gateway."""

    action: ActionRequest
    is_replay: bool


def _canonical_jsonb_value(value: Any) -> Any:
    """Normalize Python JSON values to match PostgreSQL JSONB equality semantics.

    - Dict key order is ignored.
    - Booleans remain distinct from integers (Python's True == 1 must NOT match).
    - Equivalent numeric values (e.g., 100 and 100.0, 149.5 and 149.50) compare equal.
    - Non-finite floats (NaN, Infinity) are rejected.
    """
    if value is None:
        return ("null", None)
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, int):
        return ("num", str(Decimal(value).normalize()))
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite JSON numbers are not allowed.")
        return ("num", str(Decimal(str(value)).normalize()))
    if isinstance(value, str):
        return ("str", value)
    if isinstance(value, list):
        return ("list", [_canonical_jsonb_value(item) for item in value])
    if isinstance(value, dict):
        return (
            "dict",
            [(key, _canonical_jsonb_value(value[key])) for key in sorted(value)],
        )
    raise ValueError(f"Unsupported JSON value type: {type(value).__name__}")


def canonical_request_fingerprint(
    *,
    action_type: str,
    name: str,
    description: str | None,
    requested_payload: dict[str, Any],
    context: dict[str, Any],
) -> tuple[Any, ...]:
    """Build a canonical comparable representation of an action submission."""
    return (
        action_type,
        name,
        description,
        _canonical_jsonb_value(requested_payload),
        _canonical_jsonb_value(context),
    )


def action_matches_request(existing: ActionRequest, request: ActionSubmitRequest) -> bool:
    """Return True when an existing ActionRequest matches the incoming submission canonically."""
    existing_fp = canonical_request_fingerprint(
        action_type=existing.action_type,
        name=existing.name,
        description=existing.description,
        requested_payload=existing.requested_payload,
        context=existing.context,
    )
    incoming_fp = canonical_request_fingerprint(
        action_type=request.action_type,
        name=request.name,
        description=request.description,
        requested_payload=request.requested_payload,
        context=request.context,
    )
    return existing_fp == incoming_fp


def _is_idempotency_unique_violation(exc: IntegrityError) -> bool:
    """Return True ONLY when IntegrityError came from uq_action_requests_agent_idempotency."""
    orig = exc.orig
    diag = getattr(orig, "diag", None)
    constraint_name = getattr(diag, "constraint_name", None)
    if constraint_name is not None:
        return constraint_name == _IDEMPOTENCY_CONSTRAINT_NAME
    return _IDEMPOTENCY_CONSTRAINT_NAME in str(orig)


class GatewayService:
    """Coordinates idempotent action intake, atomic audit recording, and scoped reads."""

    def __init__(
        self,
        gateway_repo: GatewayRepository | None = None,
        audit_repo: AuditRepository | None = None,
    ) -> None:
        self._gateway_repo = gateway_repo or GatewayRepository()
        self._audit_repo = audit_repo or AuditRepository()

    def _resolve_existing_action(
        self,
        existing: ActionRequest,
        payload: ActionSubmitRequest,
    ) -> SubmitActionResult:
        if action_matches_request(existing, payload):
            return SubmitActionResult(action=existing, is_replay=True)
        raise IdempotencyConflictError()

    def submit_action(
        self,
        session: Session,
        *,
        agent: Agent,
        payload: ActionSubmitRequest,
        idempotency_key: str,
        correlation_id: str,
    ) -> SubmitActionResult:
        """Persist a new ActionRequest + AuditEvent atomically, or replay/conflict safely."""
        existing = self._gateway_repo.get_action_by_idempotency_key(
            session,
            agent_id=agent.id,
            idempotency_key=idempotency_key,
        )
        if existing is not None:
            logger.info(
                "Idempotent action replay resolved",
                extra={
                    "agent_id": str(agent.id),
                    "action_id": str(existing.id),
                    "correlation_id": existing.correlation_id,
                },
            )
            return self._resolve_existing_action(existing, payload)

        action = ActionRequest(
            agent_id=agent.id,
            action_type=payload.action_type,
            name=payload.name,
            description=payload.description,
            requested_payload=dict(payload.requested_payload),
            context=dict(payload.context),
            idempotency_key=idempotency_key,
            status=ActionState.RECEIVED.value,
            policy_snapshot={},
            correlation_id=correlation_id,
        )

        try:
            self._gateway_repo.add_action_request(session, action)
            # Only safe summary metadata is stored — never raw payload, keys, or caller idem key.
            self._audit_repo.append(
                session,
                event_type="action.received",
                actor_type=AuditActorType.AGENT,
                actor_id=str(agent.id),
                action_id=action.id,
                agent_id=agent.id,
                description=f"Action request received ({action.action_type}).",
                event_data={
                    "action_type": action.action_type,
                    "status": action.status,
                    "payload_key_count": len(action.requested_payload),
                    "context_key_count": len(action.context),
                },
                correlation_id=action.correlation_id,
            )
            session.commit()
        except IntegrityError as exc:
            session.rollback()
            if _is_idempotency_unique_violation(exc):
                concurrent = self._gateway_repo.get_action_by_idempotency_key(
                    session,
                    agent_id=agent.id,
                    idempotency_key=idempotency_key,
                )
                if concurrent is not None:
                    return self._resolve_existing_action(concurrent, payload)
            logger.error(
                "Unexpected integrity error persisting action request",
                extra={"agent_id": str(agent.id), "correlation_id": correlation_id},
            )
            raise InternalServerError() from exc
        except SQLAlchemyError as exc:
            session.rollback()
            logger.error(
                "Database error persisting action request: %s",
                exc.__class__.__name__,
                extra={"agent_id": str(agent.id), "correlation_id": correlation_id},
            )
            raise InternalServerError() from exc

        logger.info(
            "Action request accepted",
            extra={
                "agent_id": str(agent.id),
                "action_id": str(action.id),
                "action_type": action.action_type,
                "correlation_id": action.correlation_id,
            },
        )
        return SubmitActionResult(action=action, is_replay=False)

    def get_action(
        self,
        session: Session,
        *,
        agent: Agent,
        action_id: UUID,
    ) -> ActionRequest:
        """Fetch an action strictly owned by agent; raise 404 for missing or foreign actions."""
        action = self._gateway_repo.get_action_by_id_for_agent(
            session,
            action_id=action_id,
            agent_id=agent.id,
        )
        if action is None:
            raise ResourceNotFoundError("Requested action was not found.")
        return action

    def list_actions(
        self,
        session: Session,
        *,
        agent: Agent,
        limit: int,
        offset: int,
        status: ActionState | None = None,
        action_type: str | None = None,
        correlation_id: str | None = None,
    ) -> tuple[list[ActionRequest], int]:
        """List paginated actions owned strictly by the authenticated agent."""
        validate_page_offset(offset)
        return self._gateway_repo.list_actions_for_agent(
            session,
            agent_id=agent.id,
            limit=limit,
            offset=offset,
            status=status,
            action_type=action_type,
            correlation_id=correlation_id,
        )
