"""Transactional domain service for the Human Approval Manager.

Strict invariants:
- Lock order is always ``ActionRequest`` FIRST, ``Approval`` SECOND.
- Service owns all transaction commits/rollbacks; repositories flush only.
- Opportunistic expiration commits EXPIRED/ESCALATED + ``approval.expired`` BEFORE raising 409.
- Never executes external business actions or creates Execution/ExecutionAttempt records.
- Never re-runs safety, policy, or risk engines.
- Never logs or stores reviewer keys, payloads, contexts, or policy rules in audit events.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.enums import ActionState, ApprovalStatus, AuditActorType, RiskLevel
from app.core.exceptions import (
    ConflictError,
    InternalServerError,
    RequestValidationError,
    ResourceNotFoundError,
)
from app.core.logging import get_logger
from app.db.base import utc_now
from app.db.models.action_request import ActionRequest
from app.db.models.approval import Approval
from app.modules.approvals.dependencies import AuthenticatedReviewer
from app.modules.approvals.repository import ApprovalRepository
from app.modules.approvals.schemas import (
    ApprovalDecisionResponse,
    ExpireApprovalsResponse,
    PendingApprovalItem,
    PendingApprovalListResponse,
)
from app.modules.audit.repository import AuditRepository

logger = get_logger(__name__)

DEFAULT_PENDING_LIMIT = 50
MAX_PENDING_LIMIT = 100
DEFAULT_EXPIRE_BATCH_SIZE = 100
MAX_EXPIRE_BATCH_SIZE = 500
_EXPIRY_ACTOR_ID = "approval-manager"


def _ensure_utc(value: datetime, *, field_name: str) -> datetime:
    """Require a timezone-aware datetime and normalize it to UTC."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware.")
    return value.astimezone(UTC)


def _is_expired(approval: Approval, now: datetime) -> bool:
    """Return True when approval has an expires_at timestamp at or before now (UTC)."""
    if approval.expires_at is None:
        return False
    return _ensure_utc(approval.expires_at, field_name="expires_at") <= _ensure_utc(
        now, field_name="now"
    )


def _build_decision_response(
    approval: Approval,
    action: ActionRequest,
    *,
    comment: str | None = None,
) -> ApprovalDecisionResponse:
    return ApprovalDecisionResponse(
        approval_id=approval.id,
        action_id=action.id,
        approval_status=ApprovalStatus(approval.status),
        action_status=ActionState(action.status),
        approver_id=approval.approver_id,
        reason=approval.reason,
        comment=comment,
        requested_at=approval.requested_at,
        decided_at=approval.decided_at,
        expires_at=approval.expires_at,
        correlation_id=action.correlation_id,
    )


class ApprovalService:
    """Coordinates listing, approving, rejecting, and expiring human approval requests."""

    def __init__(
        self,
        *,
        approval_repo: ApprovalRepository | None = None,
        audit_repo: AuditRepository | None = None,
    ) -> None:
        self._approval_repo = approval_repo or ApprovalRepository()
        self._audit_repo = audit_repo or AuditRepository()

    def _lock_and_load(
        self,
        session: Session,
        *,
        approval_id: UUID,
    ) -> tuple[ActionRequest, Approval]:
        """Acquire locks in canonical ActionRequest -> Approval order."""
        action_id = self._approval_repo.get_approval_action_id(
            session,
            approval_id=approval_id,
        )
        if action_id is None:
            raise ResourceNotFoundError(
                "Approval request was not found.",
                code="APPROVAL_NOT_FOUND",
            )

        action = self._approval_repo.lock_action_for_update(session, action_id=action_id)
        if action is None:
            raise ResourceNotFoundError(
                "Approval request was not found.",
                code="APPROVAL_NOT_FOUND",
            )

        approval = self._approval_repo.lock_approval_for_update(
            session,
            approval_id=approval_id,
            action_id=action.id,
        )
        if approval is None:
            raise ResourceNotFoundError(
                "Approval request was not found.",
                code="APPROVAL_NOT_FOUND",
            )
        return action, approval

    def _expire_locked_pair(
        self,
        session: Session,
        *,
        action: ActionRequest,
        approval: Approval,
        now: datetime,
        trigger: str,
    ) -> None:
        """Atomically expire a locked overdue approval, escalate its action, and commit."""
        previous_approval_status = approval.status
        previous_action_state = action.status

        approval.status = ApprovalStatus.EXPIRED.value
        approval.decided_at = now
        action.status = ActionState.ESCALATED.value

        self._approval_repo.save_decision(session, approval=approval, action=action)
        self._audit_repo.append(
            session,
            event_type="approval.expired",
            actor_type=AuditActorType.SYSTEM,
            actor_id=_EXPIRY_ACTOR_ID,
            action_id=action.id,
            agent_id=action.agent_id,
            description="Pending approval expired and parent action was escalated.",
            event_data={
                "approval_id": str(approval.id),
                "previous_approval_status": previous_approval_status,
                "new_approval_status": ApprovalStatus.EXPIRED.value,
                "previous_action_state": previous_action_state,
                "new_action_state": ActionState.ESCALATED.value,
                "decided_at": now.isoformat(),
                "expires_at": approval.expires_at.isoformat() if approval.expires_at else None,
                "trigger": trigger,
            },
            correlation_id=action.correlation_id,
        )
        session.commit()

    def _validate_pending_or_expire(
        self,
        session: Session,
        *,
        action: ActionRequest,
        approval: Approval,
        now: datetime,
    ) -> None:
        """Revalidate locked Approval/Action state; commit expiry before raising 409 if overdue."""
        if approval.status != ApprovalStatus.PENDING.value:
            if approval.status == ApprovalStatus.EXPIRED.value:
                raise ConflictError(
                    "Approval request has expired.",
                    code="APPROVAL_EXPIRED",
                )
            raise ConflictError(
                "Approval request has already been decided.",
                code="APPROVAL_ALREADY_DECIDED",
            )

        if action.status != ActionState.AWAITING_APPROVAL.value:
            raise ConflictError(
                "Action is not awaiting approval.",
                code="APPROVAL_ACTION_STATE_CONFLICT",
            )

        if _is_expired(approval, now):
            try:
                self._expire_locked_pair(
                    session,
                    action=action,
                    approval=approval,
                    now=now,
                    trigger="decision_attempt",
                )
            except SQLAlchemyError as exc:
                session.rollback()
                logger.error(
                    "Database error while expiring overdue approval: %s",
                    exc.__class__.__name__,
                    extra={"approval_id": str(approval.id), "action_id": str(action.id)},
                )
                raise InternalServerError() from exc
            raise ConflictError(
                "Approval request has expired and the action has been escalated.",
                code="APPROVAL_EXPIRED",
            )

    def list_pending(
        self,
        session: Session,
        *,
        limit: int = DEFAULT_PENDING_LIMIT,
        offset: int = 0,
    ) -> PendingApprovalListResponse:
        """Return paginated, non-expired PENDING approvals (strictly read-only)."""
        if isinstance(limit, bool) or not (1 <= limit <= MAX_PENDING_LIMIT):
            raise RequestValidationError(
                f"limit must be between 1 and {MAX_PENDING_LIMIT}.",
                code="VALIDATION_ERROR",
            )
        if isinstance(offset, bool) or offset < 0:
            raise RequestValidationError(
                "offset must be greater than or equal to 0.",
                code="VALIDATION_ERROR",
            )

        now = utc_now()
        rows, total = self._approval_repo.list_pending_approvals(
            session,
            now=now,
            limit=limit,
            offset=offset,
        )
        items = [
            PendingApprovalItem(
                approval_id=approval.id,
                action_id=action.id,
                agent_id=action.agent_id,
                action_type=action.action_type,
                action_name=action.name,
                action_description=action.description,
                action_status=ActionState(action.status),
                risk_score=risk.risk_score if risk is not None else None,
                risk_level=RiskLevel(risk.risk_level) if risk is not None else None,
                approval_status=ApprovalStatus(approval.status),
                approval_reason=approval.reason,
                requested_at=approval.requested_at,
                expires_at=approval.expires_at,
                created_at=approval.created_at,
                correlation_id=action.correlation_id,
            )
            for approval, action, risk in rows
        ]
        return PendingApprovalListResponse(
            items=items,
            total=total,
            limit=limit,
            offset=offset,
        )

    def approve(
        self,
        session: Session,
        *,
        approval_id: UUID,
        reviewer: AuthenticatedReviewer,
        comment: str | None = None,
    ) -> ApprovalDecisionResponse:
        """Atomically approve a non-expired PENDING approval and its parent ActionRequest."""
        action, approval = self._lock_and_load(session, approval_id=approval_id)
        now = utc_now()
        self._validate_pending_or_expire(session, action=action, approval=approval, now=now)

        previous_approval_status = approval.status
        previous_action_state = action.status
        try:
            approval.status = ApprovalStatus.APPROVED.value
            approval.decided_at = now
            approval.approver_id = reviewer.reviewer_id
            action.status = ActionState.APPROVED.value

            self._approval_repo.save_decision(session, approval=approval, action=action)
            event_data: dict[str, str | None] = {
                "approval_id": str(approval.id),
                "previous_approval_status": previous_approval_status,
                "new_approval_status": ApprovalStatus.APPROVED.value,
                "previous_action_state": previous_action_state,
                "new_action_state": ActionState.APPROVED.value,
                "decided_at": now.isoformat(),
            }
            if comment is not None:
                event_data["comment"] = comment
            self._audit_repo.append(
                session,
                event_type="approval.approved",
                actor_type=AuditActorType.HUMAN,
                actor_id=reviewer.reviewer_id,
                action_id=action.id,
                agent_id=action.agent_id,
                description="Action approved by human reviewer.",
                event_data=event_data,
                correlation_id=action.correlation_id,
            )
            session.commit()
        except SQLAlchemyError as exc:
            session.rollback()
            logger.error(
                "Database error during approval decision: %s",
                exc.__class__.__name__,
                extra={"approval_id": str(approval.id), "action_id": str(action.id)},
            )
            raise InternalServerError() from exc

        logger.info(
            "Approval granted",
            extra={
                "approval_id": str(approval.id),
                "action_id": str(action.id),
                "approver_id": reviewer.reviewer_id,
                "correlation_id": action.correlation_id,
            },
        )
        return _build_decision_response(approval, action, comment=comment)

    def reject(
        self,
        session: Session,
        *,
        approval_id: UUID,
        reviewer: AuthenticatedReviewer,
        reason: str,
    ) -> ApprovalDecisionResponse:
        """Atomically reject a non-expired PENDING approval, preserving prior request reason."""
        action, approval = self._lock_and_load(session, approval_id=approval_id)
        now = utc_now()
        self._validate_pending_or_expire(session, action=action, approval=approval, now=now)

        previous_approval_status = approval.status
        previous_action_state = action.status
        previous_request_reason = approval.reason
        try:
            approval.status = ApprovalStatus.REJECTED.value
            approval.decided_at = now
            approval.approver_id = reviewer.reviewer_id
            approval.reason = reason
            action.status = ActionState.REJECTED.value

            self._approval_repo.save_decision(session, approval=approval, action=action)
            self._audit_repo.append(
                session,
                event_type="approval.rejected",
                actor_type=AuditActorType.HUMAN,
                actor_id=reviewer.reviewer_id,
                action_id=action.id,
                agent_id=action.agent_id,
                description="Action rejected by human reviewer.",
                event_data={
                    "approval_id": str(approval.id),
                    "previous_approval_status": previous_approval_status,
                    "new_approval_status": ApprovalStatus.REJECTED.value,
                    "previous_action_state": previous_action_state,
                    "new_action_state": ActionState.REJECTED.value,
                    "decided_at": now.isoformat(),
                    "previous_request_reason": previous_request_reason,
                    "rejection_reason": reason,
                },
                correlation_id=action.correlation_id,
            )
            session.commit()
        except SQLAlchemyError as exc:
            session.rollback()
            logger.error(
                "Database error during rejection decision: %s",
                exc.__class__.__name__,
                extra={"approval_id": str(approval.id), "action_id": str(action.id)},
            )
            raise InternalServerError() from exc

        logger.info(
            "Approval rejected",
            extra={
                "approval_id": str(approval.id),
                "action_id": str(action.id),
                "approver_id": reviewer.reviewer_id,
                "correlation_id": action.correlation_id,
            },
        )
        return _build_decision_response(approval, action)

    def expire_overdue(
        self,
        session: Session,
        *,
        limit: int = DEFAULT_EXPIRE_BATCH_SIZE,
    ) -> ExpireApprovalsResponse:
        """Expire up to ``limit`` overdue PENDING approvals, committing each independently."""
        if isinstance(limit, bool) or not (1 <= limit <= MAX_EXPIRE_BATCH_SIZE):
            raise RequestValidationError(
                f"limit must be between 1 and {MAX_EXPIRE_BATCH_SIZE}.",
                code="VALIDATION_ERROR",
            )

        now = utc_now()
        candidates = self._approval_repo.list_overdue_pending_pairs(
            session,
            now=now,
            limit=limit,
        )
        expired_ids: list[UUID] = []

        for action_id, approval_id in candidates:
            try:
                action = self._approval_repo.lock_action_for_update(session, action_id=action_id)
                if action is None:
                    session.rollback()
                    continue
                approval = self._approval_repo.lock_approval_for_update(
                    session,
                    approval_id=approval_id,
                    action_id=action.id,
                )
                if approval is None:
                    session.rollback()
                    continue

                item_now = utc_now()
                if (
                    approval.status != ApprovalStatus.PENDING.value
                    or action.status != ActionState.AWAITING_APPROVAL.value
                    or not _is_expired(approval, item_now)
                ):
                    session.rollback()
                    continue

                self._expire_locked_pair(
                    session,
                    action=action,
                    approval=approval,
                    now=item_now,
                    trigger="expire_sweep",
                )
                expired_ids.append(approval.id)
            except SQLAlchemyError as exc:
                session.rollback()
                logger.error(
                    "Database error expiring approval during sweep: %s",
                    exc.__class__.__name__,
                    extra={"approval_id": str(approval_id), "action_id": str(action_id)},
                )
                continue

        return ExpireApprovalsResponse(
            expired_count=len(expired_ids),
            expired_approval_ids=expired_ids,
        )
