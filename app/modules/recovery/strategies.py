"""Pure deterministic helpers for financial detection, snapshot & risk validation."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from app.core.enums import PolicyEffect, RiskLevel
from app.db.models.audit_event import AuditEvent
from app.modules.recovery.schemas import PolicyAuthorizationStatus

# Exact normalized financial action namespaces (never substring matched).
FINANCIAL_ACTION_NAMESPACES: frozenset[str] = frozenset(
    {
        "payment",
        "billing",
        "refund",
        "payout",
        "invoice",
    }
)

_SUPPORTED_SNAPSHOT_VERSION = 1
_RECONCILIATION_OUTCOME_EVENTS = frozenset(
    {
        "execution.reconciled_succeeded",
        "execution.reconciled_failed",
        "execution.reconciliation_absent",
        "execution.reconciliation_indeterminate",
    }
)


def is_financial_action(action_type: str | None) -> bool:
    """Return True only if ``action_type`` belongs to an exact financial namespace."""
    if not isinstance(action_type, str):
        return False
    normalized = action_type.strip().lower()
    if "." not in normalized:
        return False
    namespace, remainder = normalized.split(".", 1)
    if not namespace or not remainder:
        return False
    return namespace in FINANCIAL_ACTION_NAMESPACES


@dataclass(frozen=True, slots=True)
class PolicySnapshotValidation:
    """Validated summary extracted from persisted ActionRequest.policy_snapshot."""

    status: PolicyAuthorizationStatus
    effect: PolicyEffect | None
    effective_max_risk_score_for_auto_approve: int | None
    reason_code: str
    message: str


def validate_policy_snapshot(snapshot: Any) -> PolicySnapshotValidation:
    """Strictly validate persisted ``ActionRequest.policy_snapshot`` (fail closed)."""
    if not isinstance(snapshot, dict) or not snapshot:
        return PolicySnapshotValidation(
            status=PolicyAuthorizationStatus.INVALID,
            effect=None,
            effective_max_risk_score_for_auto_approve=None,
            reason_code="POLICY_SNAPSHOT_MISSING",
            message="Persisted policy snapshot is missing or empty.",
        )

    version = snapshot.get("snapshot_version")
    if isinstance(version, bool) or version != _SUPPORTED_SNAPSHOT_VERSION:
        return PolicySnapshotValidation(
            status=PolicyAuthorizationStatus.INVALID,
            effect=None,
            effective_max_risk_score_for_auto_approve=None,
            reason_code="POLICY_SNAPSHOT_UNSUPPORTED_VERSION",
            message="Persisted policy snapshot version is unsupported or invalid.",
        )

    raw_effect = snapshot.get("final_effect")
    if not isinstance(raw_effect, str):
        return PolicySnapshotValidation(
            status=PolicyAuthorizationStatus.INVALID,
            effect=None,
            effective_max_risk_score_for_auto_approve=None,
            reason_code="POLICY_SNAPSHOT_INVALID",
            message="Persisted policy snapshot is missing a valid final_effect.",
        )
    try:
        effect = PolicyEffect(raw_effect)
    except ValueError:
        return PolicySnapshotValidation(
            status=PolicyAuthorizationStatus.INVALID,
            effect=None,
            effective_max_risk_score_for_auto_approve=None,
            reason_code="POLICY_SNAPSHOT_INVALID_EFFECT",
            message="Persisted policy snapshot contains an unrecognized final_effect.",
        )

    risk_cap = snapshot.get("effective_max_risk_score_for_auto_approve")
    if isinstance(risk_cap, bool) or not isinstance(risk_cap, int) or not (0 <= risk_cap <= 100):
        return PolicySnapshotValidation(
            status=PolicyAuthorizationStatus.INVALID,
            effect=effect,
            effective_max_risk_score_for_auto_approve=None,
            reason_code="POLICY_SNAPSHOT_INVALID_RISK_CAP",
            message="Persisted policy snapshot has an invalid risk auto-approve cap.",
        )

    reason_code = snapshot.get("reason_code")
    if not isinstance(reason_code, str) or not reason_code.strip():
        return PolicySnapshotValidation(
            status=PolicyAuthorizationStatus.INVALID,
            effect=effect,
            effective_max_risk_score_for_auto_approve=None,
            reason_code="POLICY_SNAPSHOT_INVALID",
            message="Persisted policy snapshot is missing reason_code.",
        )

    policies = snapshot.get("policies")
    evaluated_count = snapshot.get("evaluated_policy_count")
    if (
        not isinstance(policies, list)
        or isinstance(evaluated_count, bool)
        or not isinstance(evaluated_count, int)
        or evaluated_count < 0
        or evaluated_count != len(policies)
    ):
        return PolicySnapshotValidation(
            status=PolicyAuthorizationStatus.INVALID,
            effect=effect,
            effective_max_risk_score_for_auto_approve=None,
            reason_code="POLICY_SNAPSHOT_INCONSISTENT",
            message="Persisted policy snapshot policy list count is inconsistent.",
        )

    # Validate internal consistency of entries and winning policy identity.
    has_invalid_policy_record = False
    for entry in policies:
        if not isinstance(entry, dict):
            return PolicySnapshotValidation(
                status=PolicyAuthorizationStatus.INVALID,
                effect=effect,
                effective_max_risk_score_for_auto_approve=None,
                reason_code="POLICY_SNAPSHOT_INCONSISTENT",
                message="Persisted policy snapshot contains a malformed policy entry.",
            )
        if entry.get("reason_code") in ("INVALID_RELEVANT_POLICY", "INVALID_ACTION_PATTERN"):
            has_invalid_policy_record = True

    winning_id = snapshot.get("winning_policy_id")
    winning_version = snapshot.get("winning_policy_version")

    if effect in (PolicyEffect.ALLOW, PolicyEffect.REQUIRE_APPROVAL):
        if has_invalid_policy_record:
            return PolicySnapshotValidation(
                status=PolicyAuthorizationStatus.INVALID,
                effect=effect,
                effective_max_risk_score_for_auto_approve=None,
                reason_code="POLICY_SNAPSHOT_INVALID_EVIDENCE",
                message=(
                    "Policy snapshot contains invalid policy evidence alongside non-DENY effect."
                ),
            )
        if (
            not isinstance(winning_id, str)
            or not winning_id.strip()
            or isinstance(winning_version, bool)
            or not isinstance(winning_version, int)
            or winning_version < 1
        ):
            return PolicySnapshotValidation(
                status=PolicyAuthorizationStatus.INVALID,
                effect=effect,
                effective_max_risk_score_for_auto_approve=None,
                reason_code="POLICY_SNAPSHOT_INCONSISTENT",
                message="Non-DENY policy snapshot must reference a valid winning policy.",
            )

    if effect is PolicyEffect.DENY:
        return PolicySnapshotValidation(
            status=PolicyAuthorizationStatus.DENY,
            effect=PolicyEffect.DENY,
            effective_max_risk_score_for_auto_approve=risk_cap,
            reason_code="POLICY_DENIED",
            message="Persisted policy snapshot prohibits this action (DENY).",
        )

    if effect is PolicyEffect.REQUIRE_APPROVAL:
        return PolicySnapshotValidation(
            status=PolicyAuthorizationStatus.REQUIRE_APPROVAL,
            effect=PolicyEffect.REQUIRE_APPROVAL,
            effective_max_risk_score_for_auto_approve=risk_cap,
            reason_code="POLICY_REQUIRES_APPROVAL",
            message="Persisted policy snapshot requires human approval.",
        )

    return PolicySnapshotValidation(
        status=PolicyAuthorizationStatus.ALLOW,
        effect=PolicyEffect.ALLOW,
        effective_max_risk_score_for_auto_approve=risk_cap,
        reason_code="POLICY_ALLOW",
        message="Persisted policy snapshot allows this action.",
    )


@dataclass(frozen=True, slots=True)
class RiskValidationResult:
    """Result of checking the latest persisted RiskAssessment."""

    valid: bool
    missing: bool
    risk_level: RiskLevel | None
    risk_score: int | None
    reason_code: str
    message: str


def _bucket_for_score(
    score: int,
    *,
    medium_threshold: int,
    high_threshold: int,
    critical_threshold: int,
) -> RiskLevel:
    if score < medium_threshold:
        return RiskLevel.LOW
    if score < high_threshold:
        return RiskLevel.MEDIUM
    if score < critical_threshold:
        return RiskLevel.HIGH
    return RiskLevel.CRITICAL


def validate_risk_assessment(
    risk_assessment: Any | None,
    *,
    medium_threshold: int = 25,
    high_threshold: int = 50,
    critical_threshold: int = 80,
) -> RiskValidationResult:
    """Validate persisted RiskAssessment score/level consistency without recomputing history."""
    if risk_assessment is None:
        return RiskValidationResult(
            valid=True,
            missing=True,
            risk_level=None,
            risk_score=None,
            reason_code="RISK_ASSESSMENT_MISSING",
            message="No persisted risk assessment exists; human approval is required.",
        )

    raw_score = getattr(risk_assessment, "risk_score", None)
    raw_level = getattr(risk_assessment, "risk_level", None)

    if isinstance(raw_score, bool) or not isinstance(raw_score, int) or not (0 <= raw_score <= 100):
        return RiskValidationResult(
            valid=False,
            missing=False,
            risk_level=None,
            risk_score=None,
            reason_code="RISK_ASSESSMENT_INVALID",
            message="Persisted risk assessment has an invalid risk_score.",
        )

    if not isinstance(raw_level, str):
        return RiskValidationResult(
            valid=False,
            missing=False,
            risk_level=None,
            risk_score=raw_score,
            reason_code="RISK_ASSESSMENT_INVALID",
            message="Persisted risk assessment has an invalid risk_level.",
        )

    try:
        level = RiskLevel(raw_level)
    except ValueError:
        return RiskValidationResult(
            valid=False,
            missing=False,
            risk_level=None,
            risk_score=raw_score,
            reason_code="RISK_ASSESSMENT_INVALID",
            message="Persisted risk assessment contains an unrecognized risk_level.",
        )

    expected_level = _bucket_for_score(
        raw_score,
        medium_threshold=medium_threshold,
        high_threshold=high_threshold,
        critical_threshold=critical_threshold,
    )
    if level is not expected_level:
        return RiskValidationResult(
            valid=False,
            missing=False,
            risk_level=level,
            risk_score=raw_score,
            reason_code="RISK_ASSESSMENT_INCONSISTENT",
            message="Persisted risk_level does not match persisted risk_score threshold bucket.",
        )

    return RiskValidationResult(
        valid=True,
        missing=False,
        risk_level=level,
        risk_score=raw_score,
        reason_code="RISK_ASSESSMENT_VALID",
        message=f"Latest persisted risk assessment is {level.value} (score={raw_score}).",
    )


def latest_reconciliation_event_type(audit_events: Sequence[AuditEvent]) -> str | None:
    """Return the chronologically latest reconciliation outcome event type, if any."""
    relevant = [ev for ev in audit_events if ev.event_type in _RECONCILIATION_OUTCOME_EVENTS]
    if not relevant:
        return None
    relevant.sort(key=lambda ev: (ev.created_at, str(ev.id)))
    return relevant[-1].event_type


def latest_reconciliation_event_for_attempt(
    audit_events: Sequence[AuditEvent],
    attempt: object | None,
) -> str | None:
    """Return the latest reconciliation outcome explicitly bound to ``attempt.id``.

    Fails closed (returns ``None``) for legacy events lacking ``reconciled_attempt_id`` so
    stale evidence from an earlier attempt can never authorize retry on a newer attempt.
    """
    if attempt is None:
        return None
    attempt_id = str(getattr(attempt, "id", ""))
    if not attempt_id:
        return None
    relevant = [
        ev
        for ev in audit_events
        if ev.event_type in _RECONCILIATION_OUTCOME_EVENTS
        and isinstance(ev.event_data, dict)
        and ev.event_data.get("reconciled_attempt_id") == attempt_id
    ]
    if not relevant:
        return None
    relevant.sort(key=lambda ev: (ev.created_at, str(ev.id)))
    return relevant[-1].event_type


def reconciled_failed_attempt_ids(audit_events: Sequence[AuditEvent]) -> set[str]:
    """Return execution attempt IDs explicitly confirmed FAILED by reconciliation."""
    confirmed: set[str] = set()
    for ev in audit_events:
        if ev.event_type == "execution.reconciled_failed" and isinstance(ev.event_data, dict):
            raw_id = ev.event_data.get("reconciled_attempt_id")
            if isinstance(raw_id, str) and raw_id.strip():
                confirmed.add(raw_id.strip())
    return confirmed
