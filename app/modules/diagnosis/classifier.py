"""Deterministic, fail-closed FailureClassifier using closed exact error-type allowlists.

Critical safety invariants:
- ``CONFIRMED_NO_SIDE_EFFECT`` is returned from exactly ONE branch, and ONLY when:
    1. Latest finalized ``ExecutionAttempt.status`` is ``FAILED``.
    2. It satisfies the Week 4 ``AdapterOutcome.FAILED`` contract (no ambiguity).
    3. ``Execution.status`` is ``FAILED``.
    4. Structured ``error_type`` matches a closed exact allowlist of pre-side-effect tokens.
    5. Zero contradictory evidence exists (no success audit, no external ref, no verified_at,
       no discrepancy, no unresolved prior ambiguous attempt, no 5xx HTTP status, no
       contradictory action or reconciliation state).
- ``TIMEOUT``, ``UNKNOWN``, stale ``STARTED``, ambiguous 5xx, malformed responses, and
  unexpected exceptions NEVER become ``CONFIRMED_NO_SIDE_EFFECT``.
- Arbitrary provider error strings or prefixes are NEVER trusted.
"""

from __future__ import annotations

from app.core.enums import ActionState, ExecutionAttemptStatus, ExecutionState
from app.modules.diagnosis.schemas import (
    FailureCategory,
    FailureCertainty,
    FailureClassification,
    FailureSeverity,
    SanitizedFailureEvidence,
)

# Exact, closed allowlist of pre-side-effect error types (case-sensitive full match).
CONFIRMED_NO_SIDE_EFFECT_ERROR_TYPES: dict[str, tuple[FailureCategory, FailureSeverity]] = {
    # Authentication failures (rejected before execution)
    "AUTHENTICATION_ERROR": (FailureCategory.AUTHENTICATION_FAILURE, FailureSeverity.HIGH),
    "AUTH_FAILURE": (FailureCategory.AUTHENTICATION_FAILURE, FailureSeverity.HIGH),
    "INVALID_CREDENTIALS": (FailureCategory.AUTHENTICATION_FAILURE, FailureSeverity.HIGH),
    # Authorization failures (rejected before execution)
    "AUTHORIZATION_ERROR": (FailureCategory.AUTHORIZATION_FAILURE, FailureSeverity.HIGH),
    "PERMISSION_DENIED": (FailureCategory.AUTHORIZATION_FAILURE, FailureSeverity.HIGH),
    "FORBIDDEN": (FailureCategory.AUTHORIZATION_FAILURE, FailureSeverity.HIGH),
    # Validation failures (rejected before execution)
    "VALIDATION_ERROR": (FailureCategory.VALIDATION_FAILURE, FailureSeverity.LOW),
    "INVALID_REQUEST": (FailureCategory.VALIDATION_FAILURE, FailureSeverity.LOW),
    "SCHEMA_VALIDATION_FAILED": (FailureCategory.VALIDATION_FAILURE, FailureSeverity.LOW),
    # Rate limiting (rejected before execution)
    "RATE_LIMITED": (FailureCategory.RATE_LIMITED, FailureSeverity.LOW),
    "RATE_LIMIT_EXCEEDED": (FailureCategory.RATE_LIMITED, FailureSeverity.LOW),
    "TOO_MANY_REQUESTS": (FailureCategory.RATE_LIMITED, FailureSeverity.LOW),
    # Confirmed pre-execution provider unavailability (NOT generic 5xx!)
    "SERVICE_UNAVAILABLE_PRE_EXECUTION": (
        FailureCategory.PROVIDER_UNAVAILABLE,
        FailureSeverity.MEDIUM,
    ),
    "PROVIDER_UNAVAILABLE_PRE_EXECUTION": (
        FailureCategory.PROVIDER_UNAVAILABLE,
        FailureSeverity.MEDIUM,
    ),
    "MAINTENANCE_MODE": (FailureCategory.PROVIDER_UNAVAILABLE, FailureSeverity.MEDIUM),
    # Definitive business rejections (no side effect committed)
    "BUSINESS_REJECTION": (FailureCategory.BUSINESS_REJECTION, FailureSeverity.MEDIUM),
    "INSUFFICIENT_FUNDS": (FailureCategory.BUSINESS_REJECTION, FailureSeverity.MEDIUM),
    "ALREADY_REFUNDED": (FailureCategory.BUSINESS_REJECTION, FailureSeverity.MEDIUM),
    "ORDER_CLOSED": (FailureCategory.BUSINESS_REJECTION, FailureSeverity.MEDIUM),
    "POLICY_REJECTED": (FailureCategory.BUSINESS_REJECTION, FailureSeverity.MEDIUM),
    "INVALID_STATE": (FailureCategory.BUSINESS_REJECTION, FailureSeverity.MEDIUM),
}

# Exact allowlist of ambiguous error types that ALWAYS indicate POTENTIALLY_EXECUTED.
AMBIGUOUS_TIMEOUT_ERROR_TYPES: frozenset[str] = frozenset(
    {
        "TimeoutError",
        "StaleAttemptTimeout",
        "NETWORK_TIMEOUT",
        "READ_TIMEOUT",
        "GATEWAY_TIMEOUT",
        "REQUEST_TIMEOUT",
        "HTTP_504",
    }
)

AMBIGUOUS_CONNECTION_ERROR_TYPES: frozenset[str] = frozenset(
    {
        "ConnectionError",
        "ConnectionResetError",
        "BrokenPipeError",
        "CONNECTION_FAILURE",
        "CONNECTION_RESET",
        "CONNECTION_DROPPED",
        "NETWORK_ERROR",
    }
)

AMBIGUOUS_PROVIDER_ERROR_TYPES: frozenset[str] = frozenset(
    {
        "SERVICE_UNAVAILABLE",
        "PROVIDER_UNAVAILABLE",
        "BAD_GATEWAY",
        "INTERNAL_SERVER_ERROR",
        "SERVER_ERROR",
        "HTTP_500",
        "HTTP_502",
        "HTTP_503",
        "HTTP_5XX",
    }
)

_AMBIGUOUS_PRIOR_STATUSES: frozenset[str] = frozenset(
    {
        ExecutionAttemptStatus.SUCCEEDED.value,
        ExecutionAttemptStatus.UNKNOWN.value,
        ExecutionAttemptStatus.TIMEOUT.value,
        ExecutionAttemptStatus.STARTED.value,
    }
)


def _category_for_ambiguous_token(error_type: str | None) -> FailureCategory:
    if error_type is None:
        return FailureCategory.UNKNOWN_FAILURE
    if error_type in AMBIGUOUS_TIMEOUT_ERROR_TYPES:
        return FailureCategory.NETWORK_TIMEOUT
    if error_type in AMBIGUOUS_CONNECTION_ERROR_TYPES:
        return FailureCategory.CONNECTION_FAILURE
    if error_type in AMBIGUOUS_PROVIDER_ERROR_TYPES:
        return FailureCategory.PROVIDER_UNAVAILABLE
    return FailureCategory.UNKNOWN_FAILURE


def _has_contradictory_evidence_for_failed(evidence: SanitizedFailureEvidence) -> bool:
    """Return True if ANY record contradicts a confirmed zero-side-effect FAILED outcome."""
    if evidence.execution_status != ExecutionState.FAILED.value:
        return True
    if evidence.action_status in (ActionState.COMPLETED.value, ActionState.EXECUTING.value):
        return True
    if evidence.execution_verified_at is not None:
        return True
    if evidence.has_verification_discrepancy:
        return True
    if evidence.has_succeeded_audit_event:
        return True
    if evidence.has_external_reference:
        return True
    if evidence.latest_reconciliation_event in (
        "execution.reconciled_succeeded",
        "execution.reconciliation_absent",
        "execution.reconciliation_indeterminate",
    ):
        return True
    if evidence.http_status is not None and 500 <= evidence.http_status <= 599:
        return True
    # Any prior SUCCEEDED or unresolved ambiguous attempt prevents CONFIRMED_NO_SIDE_EFFECT
    # unless reconciliation explicitly confirmed FAILED.
    for prior in evidence.prior_attempts:
        if prior.status == ExecutionAttemptStatus.SUCCEEDED.value:
            return True
        if (
            prior.status in _AMBIGUOUS_PRIOR_STATUSES
            and evidence.latest_reconciliation_event != "execution.reconciled_failed"
        ):
            return True
        if (
            prior.error_type
            in (
                AMBIGUOUS_TIMEOUT_ERROR_TYPES
                | AMBIGUOUS_CONNECTION_ERROR_TYPES
                | AMBIGUOUS_PROVIDER_ERROR_TYPES
            )
            and evidence.latest_reconciliation_event != "execution.reconciled_failed"
        ):
            return True
    return False


def _is_ambiguous_5xx(evidence: SanitizedFailureEvidence) -> bool:
    return (evidence.http_status is not None and 500 <= evidence.http_status <= 599) or (
        evidence.error_type in AMBIGUOUS_PROVIDER_ERROR_TYPES
    )


class FailureClassifier:
    """Pure deterministic classifier mapping sanitized evidence to taxonomy enums."""

    def classify(self, evidence: SanitizedFailureEvidence) -> FailureClassification:
        """Classify failure category, severity, and side-effect certainty (fail closed)."""
        # Rule 1: Verification discrepancy takes highest precedence.
        if evidence.has_verification_discrepancy:
            if evidence.execution_status == ExecutionState.SUCCEEDED.value:
                return FailureClassification(
                    category=FailureCategory.VERIFICATION_DISCREPANCY,
                    severity=FailureSeverity.CRITICAL,
                    certainty=FailureCertainty.CONFIRMED_EXECUTED_INCONSISTENT,
                    may_have_executed=True,
                    classification_rule="verification_discrepancy_after_success",
                )
            return FailureClassification(
                category=FailureCategory.VERIFICATION_DISCREPANCY,
                severity=FailureSeverity.CRITICAL,
                certainty=FailureCertainty.INSUFFICIENT_EVIDENCE,
                may_have_executed=True,
                classification_rule="verification_discrepancy_contradictory_state",
                contradictory_evidence=True,
            )

        # Rule 2: Missing execution attempt -> fail closed.
        if evidence.latest_attempt_status is None:
            if evidence.execution_status == ExecutionState.UNKNOWN.value:
                return FailureClassification(
                    category=FailureCategory.UNKNOWN_FAILURE,
                    severity=FailureSeverity.HIGH,
                    certainty=FailureCertainty.INSUFFICIENT_EVIDENCE,
                    may_have_executed=True,
                    classification_rule="missing_attempt_unknown_execution",
                )
            return FailureClassification(
                category=FailureCategory.UNKNOWN_FAILURE,
                severity=(
                    FailureSeverity.HIGH
                    if evidence.execution_status
                    in (
                        ExecutionState.FAILED.value,
                        ExecutionState.ESCALATED.value,
                        ExecutionState.RECONCILING.value,
                    )
                    else FailureSeverity.MEDIUM
                ),
                certainty=FailureCertainty.INSUFFICIENT_EVIDENCE,
                may_have_executed=evidence.execution_status != ExecutionState.CREATED.value,
                classification_rule="missing_attempt",
            )

        latest_status = evidence.latest_attempt_status

        # Rule 3: In-flight or stale STARTED attempt -> NEVER confirmed zero side effect.
        if latest_status == ExecutionAttemptStatus.STARTED.value:
            if evidence.is_stale_started:
                return FailureClassification(
                    category=FailureCategory.NETWORK_TIMEOUT,
                    severity=FailureSeverity.HIGH,
                    certainty=FailureCertainty.POTENTIALLY_EXECUTED,
                    may_have_executed=True,
                    classification_rule="stale_started_attempt",
                )
            return FailureClassification(
                category=FailureCategory.UNKNOWN_FAILURE,
                severity=FailureSeverity.HIGH,
                certainty=FailureCertainty.POTENTIALLY_EXECUTED,
                may_have_executed=True,
                classification_rule="attempt_in_progress",
            )

        # Rule 4: TIMEOUT attempt -> NEVER CONFIRMED_NO_SIDE_EFFECT.
        if latest_status == ExecutionAttemptStatus.TIMEOUT.value:
            if (
                evidence.execution_status == ExecutionState.FAILED.value
                and evidence.latest_reconciliation_event == "execution.reconciled_failed"
            ):
                return FailureClassification(
                    category=FailureCategory.NETWORK_TIMEOUT,
                    severity=FailureSeverity.MEDIUM,
                    certainty=FailureCertainty.INSUFFICIENT_EVIDENCE,
                    may_have_executed=True,
                    classification_rule="timeout_later_reconciled_failed",
                )
            if (
                evidence.execution_status == ExecutionState.SUCCEEDED.value
                and evidence.has_reconciliation_succeeded
            ):
                return FailureClassification(
                    category=FailureCategory.NETWORK_TIMEOUT,
                    severity=FailureSeverity.LOW,
                    certainty=FailureCertainty.INSUFFICIENT_EVIDENCE,
                    may_have_executed=True,
                    classification_rule="timeout_later_reconciled_succeeded",
                )
            return FailureClassification(
                category=FailureCategory.NETWORK_TIMEOUT,
                severity=FailureSeverity.HIGH,
                certainty=FailureCertainty.POTENTIALLY_EXECUTED,
                may_have_executed=True,
                classification_rule="attempt_timeout",
            )

        # Rule 5: UNKNOWN attempt -> NEVER CONFIRMED_NO_SIDE_EFFECT.
        if latest_status == ExecutionAttemptStatus.UNKNOWN.value:
            category = _category_for_ambiguous_token(evidence.error_type)
            if (
                evidence.execution_status == ExecutionState.FAILED.value
                and evidence.latest_reconciliation_event == "execution.reconciled_failed"
            ):
                return FailureClassification(
                    category=category,
                    severity=FailureSeverity.MEDIUM,
                    certainty=FailureCertainty.INSUFFICIENT_EVIDENCE,
                    may_have_executed=True,
                    classification_rule="unknown_later_reconciled_failed",
                )
            if (
                evidence.execution_status == ExecutionState.SUCCEEDED.value
                and evidence.has_reconciliation_succeeded
            ):
                return FailureClassification(
                    category=category,
                    severity=FailureSeverity.LOW,
                    certainty=FailureCertainty.INSUFFICIENT_EVIDENCE,
                    may_have_executed=True,
                    classification_rule="unknown_later_reconciled_succeeded",
                )
            return FailureClassification(
                category=category,
                severity=FailureSeverity.HIGH,
                certainty=FailureCertainty.POTENTIALLY_EXECUTED,
                may_have_executed=True,
                classification_rule="attempt_unknown",
            )

        # Rule 6: SUCCEEDED attempt (discrepancy already handled by Rule 1).
        if latest_status == ExecutionAttemptStatus.SUCCEEDED.value:
            if evidence.execution_status == ExecutionState.SUCCEEDED.value:
                return FailureClassification(
                    category=FailureCategory.UNKNOWN_FAILURE,
                    severity=FailureSeverity.LOW,
                    certainty=FailureCertainty.INSUFFICIENT_EVIDENCE,
                    may_have_executed=True,
                    classification_rule="no_failure_recorded",
                )
            return FailureClassification(
                category=FailureCategory.UNKNOWN_FAILURE,
                severity=FailureSeverity.HIGH,
                certainty=FailureCertainty.INSUFFICIENT_EVIDENCE,
                may_have_executed=True,
                classification_rule="succeeded_attempt_contradictory_execution",
                contradictory_evidence=True,
            )

        # Rule 7: FAILED attempt -> strict conjunction required for CONFIRMED_NO_SIDE_EFFECT.
        if latest_status == ExecutionAttemptStatus.FAILED.value:
            # Ambiguous 5xx or timeout/connection error types can NEVER be zero-side-effect.
            if _is_ambiguous_5xx(evidence):
                return FailureClassification(
                    category=FailureCategory.PROVIDER_UNAVAILABLE,
                    severity=FailureSeverity.HIGH,
                    certainty=FailureCertainty.POTENTIALLY_EXECUTED,
                    may_have_executed=True,
                    classification_rule="failed_attempt_ambiguous_5xx",
                    contradictory_evidence=evidence.execution_status == ExecutionState.FAILED.value,
                )

            if evidence.error_type in AMBIGUOUS_TIMEOUT_ERROR_TYPES:
                return FailureClassification(
                    category=FailureCategory.NETWORK_TIMEOUT,
                    severity=FailureSeverity.HIGH,
                    certainty=FailureCertainty.POTENTIALLY_EXECUTED,
                    may_have_executed=True,
                    classification_rule="failed_attempt_ambiguous_timeout",
                    contradictory_evidence=True,
                )

            if evidence.error_type in AMBIGUOUS_CONNECTION_ERROR_TYPES:
                return FailureClassification(
                    category=FailureCategory.CONNECTION_FAILURE,
                    severity=FailureSeverity.HIGH,
                    certainty=FailureCertainty.POTENTIALLY_EXECUTED,
                    may_have_executed=True,
                    classification_rule="failed_attempt_ambiguous_connection",
                    contradictory_evidence=True,
                )

            if _has_contradictory_evidence_for_failed(evidence):
                return FailureClassification(
                    category=(
                        CONFIRMED_NO_SIDE_EFFECT_ERROR_TYPES[evidence.error_type][0]
                        if evidence.error_type in CONFIRMED_NO_SIDE_EFFECT_ERROR_TYPES
                        else FailureCategory.UNKNOWN_FAILURE
                    ),
                    severity=FailureSeverity.HIGH,
                    certainty=FailureCertainty.INSUFFICIENT_EVIDENCE,
                    may_have_executed=True,
                    classification_rule="contradictory_evidence_blocks_confirmed_failure",
                    contradictory_evidence=True,
                )

            if evidence.error_type is None:
                return FailureClassification(
                    category=FailureCategory.UNKNOWN_FAILURE,
                    severity=FailureSeverity.MEDIUM,
                    certainty=FailureCertainty.INSUFFICIENT_EVIDENCE,
                    may_have_executed=True,
                    classification_rule="missing_structured_error_type",
                )

            allowlisted = CONFIRMED_NO_SIDE_EFFECT_ERROR_TYPES.get(evidence.error_type)
            if allowlisted is not None:
                category, severity = allowlisted
                # The ONLY branch in the entire classifier allowed to return
                # CONFIRMED_NO_SIDE_EFFECT.
                return FailureClassification(
                    category=category,
                    severity=severity,
                    certainty=FailureCertainty.CONFIRMED_NO_SIDE_EFFECT,
                    may_have_executed=False,
                    classification_rule="confirmed_allowlisted_pre_side_effect_failure",
                )

            # Unrecognized structured error_type -> fail closed.
            return FailureClassification(
                category=FailureCategory.UNKNOWN_FAILURE,
                severity=FailureSeverity.MEDIUM,
                certainty=FailureCertainty.INSUFFICIENT_EVIDENCE,
                may_have_executed=True,
                classification_rule="unrecognized_structured_error_type",
            )

        # Fallback for any unexpected status string -> fail closed.
        return FailureClassification(
            category=FailureCategory.UNKNOWN_FAILURE,
            severity=FailureSeverity.HIGH,
            certainty=FailureCertainty.INSUFFICIENT_EVIDENCE,
            may_have_executed=True,
            classification_rule="unsupported_attempt_status",
        )
