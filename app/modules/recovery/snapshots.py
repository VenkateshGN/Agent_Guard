"""Pure helpers for strategy selection and immutable eligibility snapshots (Step 5E)."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from app.core.enums import ExecutionState, RecoveryAction
from app.db.models.audit_event import AuditEvent
from app.db.models.execution import Execution
from app.db.models.execution_attempt import ExecutionAttempt
from app.modules.diagnosis.schemas import DiagnosisResult, FailureCategory, FailureCertainty
from app.modules.execution.adapters.base import AdapterCapabilities
from app.modules.recovery.schemas import RecoveryEligibilityResult
from app.modules.recovery.strategies import latest_reconciliation_event_for_attempt

ELIGIBILITY_SNAPSHOT_VERSION = 1


def select_proposed_recovery_action(
    *,
    execution: Execution,
    attempts: Sequence[ExecutionAttempt],
    audit_events: Sequence[AuditEvent],
    diagnosis: DiagnosisResult,
    capabilities: AdapterCapabilities | None,
    max_retry_attempts: int,
) -> RecoveryAction:
    """Deterministically propose a RecoveryAction from diagnosis, state, and capabilities."""
    ordered = sorted(attempts, key=lambda item: (item.attempt_number, str(item.id)))
    attempt_count = len(ordered)
    latest_attempt = ordered[-1] if ordered else None
    latest_recon = latest_reconciliation_event_for_attempt(audit_events, latest_attempt)

    if (
        diagnosis.category is FailureCategory.VERIFICATION_DISCREPANCY
        or diagnosis.certainty is FailureCertainty.CONFIRMED_EXECUTED_INCONSISTENT
    ):
        return RecoveryAction.ESCALATE

    if execution.status == ExecutionState.SUCCEEDED.value:
        return RecoveryAction.NO_ACTION

    if execution.status in (ExecutionState.UNKNOWN.value, ExecutionState.RECONCILING.value):
        if (
            execution.status == ExecutionState.UNKNOWN.value
            and latest_recon == "execution.reconciliation_absent"
            and capabilities is not None
            and capabilities.supports_outcome_lookup
            and capabilities.supports_authoritative_absence
            and capabilities.supports_retry_after_absent
            and attempt_count < max_retry_attempts
        ):
            return RecoveryAction.RETRY
        if capabilities is not None and capabilities.supports_outcome_lookup:
            return RecoveryAction.RECONCILE
        return RecoveryAction.ESCALATE

    if (
        execution.status == ExecutionState.FAILED.value
        and diagnosis.certainty is FailureCertainty.CONFIRMED_NO_SIDE_EFFECT
        and diagnosis.may_have_executed is False
    ):
        if (
            capabilities is not None
            and capabilities.supports_retry_after_failed
            and attempt_count < max_retry_attempts
        ):
            return RecoveryAction.RETRY
        return RecoveryAction.ESCALATE

    return RecoveryAction.ESCALATE


def _required_capability_names(
    *,
    recovery_action: RecoveryAction,
    execution_status: str,
) -> list[str]:
    if recovery_action is RecoveryAction.RETRY:
        if execution_status == ExecutionState.UNKNOWN.value:
            return [
                "supports_outcome_lookup",
                "supports_authoritative_absence",
                "supports_retry_after_absent",
            ]
        return ["supports_retry_after_failed"]
    if recovery_action is RecoveryAction.RECONCILE:
        return ["supports_outcome_lookup"]
    if recovery_action is RecoveryAction.COMPENSATE:
        return ["supports_compensation"]
    return []


def _verified_capability_names(capabilities: AdapterCapabilities | None) -> list[str]:
    if capabilities is None:
        return []
    names: list[str] = []
    if capabilities.supports_outcome_lookup:
        names.append("supports_outcome_lookup")
    if capabilities.supports_authoritative_absence:
        names.append("supports_authoritative_absence")
    if capabilities.supports_retry_after_absent:
        names.append("supports_retry_after_absent")
    if capabilities.supports_retry_after_failed:
        names.append("supports_retry_after_failed")
    if capabilities.supports_outcome_verification:
        names.append("supports_outcome_verification")
    return names


def build_eligibility_snapshot(
    *,
    recovery_action: RecoveryAction,
    execution: Execution,
    basis_attempt: ExecutionAttempt | None,
    attempt_count: int,
    max_total_attempts: int,
    backoff_seconds: float,
    diagnosis: DiagnosisResult,
    eligibility_result: RecoveryEligibilityResult,
    capabilities: AdapterCapabilities | None,
    created_at: datetime,
) -> dict[str, Any]:
    """Construct the immutable JSON-serializable snapshot stored in RecoveryDecision.details."""
    ts = created_at.astimezone(UTC)
    prev_completed = (
        basis_attempt.completed_at.astimezone(UTC).isoformat()
        if basis_attempt is not None and basis_attempt.completed_at is not None
        else None
    )
    earliest_retry_at: str | None = None
    effective_backoff = float(backoff_seconds) if recovery_action is RecoveryAction.RETRY else 0.0
    if recovery_action is RecoveryAction.RETRY:
        earliest_retry_at = (ts + timedelta(seconds=effective_backoff)).isoformat()

    return {
        "snapshot_version": ELIGIBILITY_SNAPSHOT_VERSION,
        "diagnosis_category": diagnosis.category.value,
        "diagnosis_certainty": diagnosis.certainty.value,
        "diagnosis_severity": diagnosis.severity.value,
        "basis_attempt_id": str(basis_attempt.id) if basis_attempt is not None else None,
        "basis_attempt_number": basis_attempt.attempt_number if basis_attempt is not None else None,
        "previous_completed_at": prev_completed,
        "backoff_seconds": effective_backoff,
        "earliest_retry_at": earliest_retry_at,
        "max_total_attempts": max_total_attempts,
        "current_attempt_count": attempt_count,
        "policy_effect": (
            eligibility_result.policy_effect.value
            if eligibility_result.policy_effect is not None
            else None
        ),
        "risk_level": (
            eligibility_result.risk_level.value
            if eligibility_result.risk_level is not None
            else None
        ),
        "is_financial": eligibility_result.financial_action,
        "requires_human_approval": eligibility_result.human_approval_required,
        "automatic_approval_eligible": eligibility_result.automatic_approval_eligible,
        "required_adapter_capabilities": _required_capability_names(
            recovery_action=recovery_action,
            execution_status=execution.status,
        ),
        "verified_adapter_capabilities": _verified_capability_names(capabilities),
        "eligibility_reason_codes": [r.code for r in eligibility_result.reasons],
        "created_at": ts.isoformat(),
    }


def parse_iso_utc(raw: Any) -> datetime | None:
    """Parse an ISO-8601 timezone-aware timestamp strictly into UTC."""
    if not isinstance(raw, str):
        return None
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC)


def validate_eligibility_snapshot(details: Any) -> tuple[bool, int | None, datetime | None]:
    """Validate immutable snapshot required for RETRY authorization.

    Returns ``(is_valid, max_total_attempts, earliest_retry_at)``.
    """
    if not isinstance(details, dict) or not details:
        return False, None, None
    version = details.get("snapshot_version")
    if isinstance(version, bool) or version != ELIGIBILITY_SNAPSHOT_VERSION:
        return False, None, None
    max_total = details.get("max_total_attempts")
    if isinstance(max_total, bool) or not isinstance(max_total, int) or max_total < 1:
        return False, None, None
    earliest_retry = parse_iso_utc(details.get("earliest_retry_at"))
    if earliest_retry is None:
        return False, None, None
    required_caps = details.get("required_adapter_capabilities")
    verified_caps = details.get("verified_adapter_capabilities")
    if not isinstance(required_caps, list) or not isinstance(verified_caps, list):
        return False, None, None
    if not all(isinstance(c, str) for c in required_caps):
        return False, None, None
    if not all(isinstance(c, str) for c in verified_caps):
        return False, None, None
    return True, max_total, earliest_retry
