"""Unit tests for the Step 3F-2 Human Approval Manager domain layer."""

from __future__ import annotations

from datetime import UTC, timedelta
from unittest.mock import MagicMock, call
from uuid import uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy.exc import OperationalError

from app.core.enums import ActionState, ApprovalStatus, AuditActorType, RiskLevel
from app.core.exceptions import (
    ConflictError,
    IdempotencyConflictError,
    InternalServerError,
    RequestValidationError,
    ResourceNotFoundError,
)
from app.db.base import utc_now
from app.db.models import ActionRequest, Approval, RiskAssessment
from app.modules.approvals.dependencies import AuthenticatedReviewer
from app.modules.approvals.schemas import (
    ApprovalDecisionResponse,
    ApproveActionRequest,
    PendingApprovalItem,
    RejectActionRequest,
)
from app.modules.approvals.service import ApprovalService


def _reviewer(reviewer_id: str = "reviewer-alice") -> AuthenticatedReviewer:
    return AuthenticatedReviewer(reviewer_id=reviewer_id)


def _make_action(
    *,
    status: ActionState = ActionState.AWAITING_APPROVAL,
    action_type: str = "payment.refund",
) -> ActionRequest:
    now = utc_now()
    return ActionRequest(
        id=uuid4(),
        agent_id=uuid4(),
        action_type=action_type,
        name="Refund customer order",
        description="Issue refund for disputed charge",
        requested_payload={"order_id": "ord-9", "amount": 1200, "secret_note": "TOP_SECRET"},
        context={"ticket_id": "T-42"},
        idempotency_key=f"idem-{uuid4().hex[:10]}",
        status=status.value,
        policy_snapshot={"final_effect": "REQUIRE_APPROVAL", "rules": {"secret": "hidden"}},
        correlation_id=f"corr-{uuid4().hex[:12]}",
        created_at=now - timedelta(minutes=10),
        updated_at=now - timedelta(minutes=10),
    )


def _make_approval(
    *,
    action: ActionRequest,
    status: ApprovalStatus = ApprovalStatus.PENDING,
    expires_delta: timedelta | None = timedelta(minutes=30),
    reason: str = "Human approval required by policy.",
) -> Approval:
    now = utc_now()
    requested_at = now - timedelta(minutes=5)
    return Approval(
        id=uuid4(),
        action_id=action.id,
        status=status.value,
        requested_at=requested_at,
        decided_at=None if status is ApprovalStatus.PENDING else now - timedelta(minutes=1),
        expires_at=requested_at + expires_delta if expires_delta is not None else None,
        approver_id=None if status is ApprovalStatus.PENDING else "reviewer-prior",
        reason=reason,
        created_at=requested_at,
        updated_at=requested_at,
    )


def _make_service(
    *,
    action: ActionRequest | None = None,
    approval: Approval | None = None,
) -> tuple[ApprovalService, MagicMock, MagicMock, MagicMock]:
    session = MagicMock()
    approval_repo = MagicMock()
    audit_repo = MagicMock()

    approval_repo.get_approval_action_id.return_value = (
        action.id if action is not None and approval is not None else None
    )
    approval_repo.lock_action_for_update.return_value = action
    approval_repo.lock_approval_for_update.return_value = approval
    svc = ApprovalService(approval_repo=approval_repo, audit_repo=audit_repo)
    return svc, session, approval_repo, audit_repo


def test_approve_request_schema_validation() -> None:
    assert ApproveActionRequest().comment is None
    assert ApproveActionRequest(comment="   ").comment is None
    assert ApproveActionRequest(comment="  Looks good  ").comment == "Looks good"
    with pytest.raises(ValidationError):
        ApproveActionRequest(comment="x" * 1001)
    with pytest.raises(ValidationError):
        ApproveActionRequest(comment="bad\x00value")
    with pytest.raises(ValidationError):
        ApproveActionRequest(unexpected="nope")  # type: ignore[call-arg]


@pytest.mark.parametrize("bad_reason", ["", "   ", "ab", " a ", "x" * 1001, "bad\nline", "a\x00b"])
def test_reject_request_schema_rejects_invalid_reasons(bad_reason: str) -> None:
    with pytest.raises(ValidationError):
        RejectActionRequest(reason=bad_reason)


def test_reject_request_schema_strips_and_forbids_extras() -> None:
    req = RejectActionRequest(reason="  Missing invoice verification.  ")
    assert req.reason == "Missing invoice verification."
    with pytest.raises(ValidationError):
        RejectActionRequest(reason="Valid reason", extra_field=True)  # type: ignore[call-arg]


def test_public_schemas_exclude_sensitive_fields() -> None:
    forbidden = {
        "requested_payload",
        "context",
        "policy_snapshot",
        "rules",
        "factors",
        "api_key",
        "reviewer_api_key",
    }
    assert forbidden.isdisjoint(PendingApprovalItem.model_fields)
    assert forbidden.isdisjoint(ApprovalDecisionResponse.model_fields)


def test_list_pending_returns_safe_projection_and_validates_pagination() -> None:
    action = _make_action()
    approval = _make_approval(action=action)
    risk = RiskAssessment(
        id=uuid4(),
        action_id=action.id,
        risk_score=65,
        risk_level=RiskLevel.HIGH.value,
        reason="High value refund.",
        factors={"secret_factor": 1},
        evaluated_policy_version=2,
        created_at=utc_now(),
    )
    svc, session, approval_repo, audit_repo = _make_service()
    approval_repo.list_pending_approvals.return_value = ([(approval, action, risk)], 1)

    res = svc.list_pending(session, limit=25, offset=0)

    assert res.total == 1
    assert res.limit == 25
    assert res.offset == 0
    item = res.items[0]
    assert item.approval_id == approval.id
    assert item.action_id == action.id
    assert item.risk_score == 65
    assert item.risk_level is RiskLevel.HIGH
    assert item.approval_status is ApprovalStatus.PENDING
    assert "TOP_SECRET" not in res.model_dump_json()
    session.commit.assert_not_called()
    audit_repo.append.assert_not_called()

    with pytest.raises(RequestValidationError):
        svc.list_pending(session, limit=0, offset=0)
    with pytest.raises(RequestValidationError):
        svc.list_pending(session, limit=101, offset=0)
    with pytest.raises(RequestValidationError):
        svc.list_pending(session, limit=10, offset=-1)


def test_approve_valid_pending_locks_in_order_and_commits_atomically() -> None:
    action = _make_action()
    approval = _make_approval(action=action)
    svc, session, approval_repo, audit_repo = _make_service(action=action, approval=approval)

    # Track exact call sequence to verify ActionRequest -> Approval lock order.
    events: list[str] = []
    approval_repo.lock_action_for_update.side_effect = lambda *_a, **_k: (
        events.append("lock_action") or action
    )
    approval_repo.lock_approval_for_update.side_effect = lambda *_a, **_k: (
        events.append("lock_approval") or approval
    )

    resp = svc.approve(
        session,
        approval_id=approval.id,
        reviewer=_reviewer("reviewer-bob"),
        comment="Verified with finance.",
    )

    assert events == ["lock_action", "lock_approval"]
    assert resp.approval_status is ApprovalStatus.APPROVED
    assert resp.action_status is ActionState.APPROVED
    assert resp.approver_id == "reviewer-bob"
    assert resp.comment == "Verified with finance."
    assert resp.decided_at is not None and resp.decided_at.tzinfo == UTC
    assert resp.decided_at >= resp.requested_at
    assert resp.correlation_id == action.correlation_id
    approval_repo.save_decision.assert_called_once()
    audit_kwargs = audit_repo.append.call_args.kwargs
    assert audit_kwargs["event_type"] == "approval.approved"
    assert audit_kwargs["actor_type"] is AuditActorType.HUMAN
    assert audit_kwargs["actor_id"] == "reviewer-bob"
    assert audit_kwargs["correlation_id"] == action.correlation_id
    assert audit_kwargs["event_data"]["comment"] == "Verified with finance."
    session.commit.assert_called_once()


def test_reject_preserves_previous_request_reason_in_audit_metadata() -> None:
    action = _make_action()
    approval = _make_approval(action=action, reason="Refund exceeds auto-approval threshold.")
    svc, session, approval_repo, audit_repo = _make_service(action=action, approval=approval)

    resp = svc.reject(
        session,
        approval_id=approval.id,
        reviewer=_reviewer("reviewer-carol"),
        reason="Chargeback already resolved externally.",
    )

    assert resp.approval_status is ApprovalStatus.REJECTED
    assert resp.action_status is ActionState.REJECTED
    assert resp.approver_id == "reviewer-carol"
    assert resp.reason == "Chargeback already resolved externally."
    assert resp.decided_at is not None and resp.decided_at.tzinfo == UTC
    approval_repo.save_decision.assert_called_once()
    audit_kwargs = audit_repo.append.call_args.kwargs
    assert audit_kwargs["event_type"] == "approval.rejected"
    assert audit_kwargs["actor_type"] is AuditActorType.HUMAN
    assert audit_kwargs["actor_id"] == "reviewer-carol"
    assert (
        audit_kwargs["event_data"]["previous_request_reason"]
        == "Refund exceeds auto-approval threshold."
    )
    assert (
        audit_kwargs["event_data"]["rejection_reason"] == "Chargeback already resolved externally."
    )
    session.commit.assert_called_once()


def test_overdue_approval_commits_expiry_before_raising_409_conflict() -> None:
    action = _make_action()
    approval = _make_approval(
        action=action,
        expires_delta=timedelta(seconds=1),
        reason="Original policy reason.",
    )
    # Force expires_at strictly into the past while still > requested_at.
    approval.requested_at = utc_now() - timedelta(minutes=30)
    approval.expires_at = utc_now() - timedelta(minutes=5)
    svc, session, _approval_repo, audit_repo = _make_service(action=action, approval=approval)

    with pytest.raises(ConflictError) as exc_info:
        svc.approve(session, approval_id=approval.id, reviewer=_reviewer())

    assert not isinstance(exc_info.value, IdempotencyConflictError)
    assert exc_info.value.status_code == 409
    assert exc_info.value.code == "APPROVAL_EXPIRED"
    assert approval.status == ApprovalStatus.EXPIRED.value
    assert action.status == ActionState.ESCALATED.value
    assert approval.reason == "Original policy reason."
    assert approval.decided_at is not None and approval.decided_at.tzinfo == UTC
    audit_kwargs = audit_repo.append.call_args.kwargs
    assert audit_kwargs["event_type"] == "approval.expired"
    assert audit_kwargs["actor_type"] is AuditActorType.SYSTEM
    assert audit_kwargs["actor_id"] == "approval-manager"
    assert audit_kwargs["event_data"]["trigger"] == "decision_attempt"
    session.commit.assert_called_once()


@pytest.mark.parametrize(
    ("terminal_status", "expected_code"),
    [
        (ApprovalStatus.APPROVED, "APPROVAL_ALREADY_DECIDED"),
        (ApprovalStatus.REJECTED, "APPROVAL_ALREADY_DECIDED"),
        (ApprovalStatus.CANCELLED, "APPROVAL_ALREADY_DECIDED"),
        (ApprovalStatus.EXPIRED, "APPROVAL_EXPIRED"),
    ],
)
def test_terminal_approval_cannot_be_decided_again(
    terminal_status: ApprovalStatus,
    expected_code: str,
) -> None:
    action = _make_action(status=ActionState.APPROVED)
    approval = _make_approval(action=action, status=terminal_status)
    svc, session, _approval_repo, audit_repo = _make_service(action=action, approval=approval)

    with pytest.raises(ConflictError) as exc_info:
        svc.approve(session, approval_id=approval.id, reviewer=_reviewer())

    assert exc_info.value.status_code == 409
    assert exc_info.value.code == expected_code
    audit_repo.append.assert_not_called()
    session.commit.assert_not_called()


def test_wrong_action_state_raises_conflict_without_writes() -> None:
    action = _make_action(status=ActionState.REJECTED)
    approval = _make_approval(action=action, status=ApprovalStatus.PENDING)
    svc, session, _approval_repo, audit_repo = _make_service(action=action, approval=approval)

    with pytest.raises(ConflictError) as exc_info:
        svc.approve(session, approval_id=approval.id, reviewer=_reviewer())

    assert exc_info.value.status_code == 409
    assert exc_info.value.code == "APPROVAL_ACTION_STATE_CONFLICT"
    audit_repo.append.assert_not_called()
    session.commit.assert_not_called()


def test_unknown_approval_raises_404() -> None:
    svc, session, approval_repo, _audit_repo = _make_service()
    approval_repo.get_approval_action_id.return_value = None

    with pytest.raises(ResourceNotFoundError) as exc_info:
        svc.approve(session, approval_id=uuid4(), reviewer=_reviewer())

    assert exc_info.value.status_code == 404
    assert exc_info.value.code == "APPROVAL_NOT_FOUND"


def test_audit_failure_rolls_back_approve_and_reject() -> None:
    action = _make_action()
    approval = _make_approval(action=action)
    svc, session, _approval_repo, audit_repo = _make_service(action=action, approval=approval)
    audit_repo.append.side_effect = OperationalError("INSERT", {}, Exception("audit down"))

    with pytest.raises(InternalServerError):
        svc.approve(session, approval_id=approval.id, reviewer=_reviewer())

    session.rollback.assert_called_once()
    session.commit.assert_not_called()

    # Reset and verify reject rollback too.
    session.reset_mock()
    action2 = _make_action()
    approval2 = _make_approval(action=action2)
    svc2, session2, _repo2, audit2 = _make_service(action=action2, approval=approval2)
    audit2.append.side_effect = OperationalError("INSERT", {}, Exception("audit down"))

    with pytest.raises(InternalServerError):
        svc2.reject(
            session2,
            approval_id=approval2.id,
            reviewer=_reviewer(),
            reason="Rejected due to anomaly.",
        )

    session2.rollback.assert_called_once()
    session2.commit.assert_not_called()


def test_expire_overdue_commits_independently_and_isolates_failures() -> None:
    now = utc_now()
    action_1 = _make_action()
    approval_1 = _make_approval(action=action_1)
    approval_1.requested_at = now - timedelta(hours=2)
    approval_1.expires_at = now - timedelta(minutes=10)

    action_2 = _make_action()
    approval_2 = _make_approval(action=action_2)
    approval_2.requested_at = now - timedelta(hours=2)
    approval_2.expires_at = now - timedelta(minutes=5)

    action_3 = _make_action()
    approval_3 = _make_approval(action=action_3, status=ApprovalStatus.APPROVED)  # raced

    svc, session, approval_repo, audit_repo = _make_service()
    approval_repo.list_overdue_pending_pairs.return_value = [
        (action_1.id, approval_1.id),
        (action_2.id, approval_2.id),
        (action_3.id, approval_3.id),
    ]
    approval_repo.lock_action_for_update.side_effect = [action_1, action_2, action_3]
    approval_repo.lock_approval_for_update.side_effect = [approval_1, approval_2, approval_3]
    session.commit.side_effect = [None, OperationalError("COMMIT", {}, Exception("boom"))]

    result = svc.expire_overdue(session, limit=10)

    assert result.expired_count == 1
    assert result.expired_approval_ids == [approval_1.id]
    assert approval_1.status == ApprovalStatus.EXPIRED.value
    assert action_1.status == ActionState.ESCALATED.value
    assert approval_repo.lock_action_for_update.call_args_list == [
        call(session, action_id=action_1.id),
        call(session, action_id=action_2.id),
        call(session, action_id=action_3.id),
    ]
    assert audit_repo.append.call_args_list[0].kwargs["event_data"]["trigger"] == "expire_sweep"
    assert session.commit.call_count == 2
    assert session.rollback.call_count == 2  # failure on #2 + skip on #3
