"""Pure strategy-specific safety and AdapterCapabilities eligibility checks (Step 5D)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from app.core.enums import ExecutionAttemptStatus, ExecutionState, RecoveryAction
from app.db.models.audit_event import AuditEvent
from app.db.models.execution import Execution
from app.db.models.execution_attempt import ExecutionAttempt
from app.modules.diagnosis.schemas import DiagnosisResult, FailureCategory, FailureCertainty
from app.modules.execution.adapters.base import AdapterCapabilities
from app.modules.recovery.schemas import AdapterCapabilityAssessment, EligibilityReason
from app.modules.recovery.strategies import (
    latest_reconciliation_event_for_attempt,
    reconciled_absent_attempt_ids,
    reconciled_failed_attempt_ids,
)

_AMBIGUOUS_PRIOR_STATUSES = frozenset(
    {
        ExecutionAttemptStatus.SUCCEEDED.value,
        ExecutionAttemptStatus.UNKNOWN.value,
        ExecutionAttemptStatus.TIMEOUT.value,
        ExecutionAttemptStatus.STARTED.value,
    }
)


@dataclass(frozen=True, slots=True)
class StrategyEvaluation:
    """Outcome of strategy-specific safety, capability, and attempt-limit checks."""

    eligible: bool
    force_human_approval: bool
    capability_assessment: AdapterCapabilityAssessment
    reasons: tuple[EligibilityReason, ...]
    attempt_count: int | None = None
    max_retry_attempts: int | None = None


def _build_capability_assessment(
    capabilities: AdapterCapabilities | None,
    *,
    satisfied: bool,
) -> AdapterCapabilityAssessment:
    if capabilities is None:
        return AdapterCapabilityAssessment(
            adapter_registered=False,
            supports_outcome_lookup=False,
            supports_authoritative_absence=False,
            supports_retry_after_absent=False,
            supports_retry_after_failed=False,
            supports_outcome_verification=False,
            supports_compensation=False,
            required_capabilities_satisfied=False,
        )
    return AdapterCapabilityAssessment(
        adapter_registered=True,
        supports_outcome_lookup=bool(capabilities.supports_outcome_lookup),
        supports_authoritative_absence=bool(capabilities.supports_authoritative_absence),
        supports_retry_after_absent=bool(capabilities.supports_retry_after_absent),
        supports_retry_after_failed=bool(capabilities.supports_retry_after_failed),
        supports_outcome_verification=bool(capabilities.supports_outcome_verification),
        # Existing AdapterCapabilities defines no compensation capability flag -> always False.
        supports_compensation=False,
        required_capabilities_satisfied=satisfied,
    )


def _has_contradictory_retry_history(
    *,
    execution: Execution,
    attempts: Sequence[ExecutionAttempt],
    audit_events: Sequence[AuditEvent],
    diagnosis: DiagnosisResult,
) -> bool:
    if execution.verified_at is not None:
        return True
    if execution.external_reference is not None:
        return True
    if any(att.external_reference is not None for att in attempts):
        return True
    if diagnosis.category is FailureCategory.VERIFICATION_DISCREPANCY:
        return True
    if diagnosis.certainty is FailureCertainty.CONFIRMED_EXECUTED_INCONSISTENT:
        return True
    return any(
        ev.event_type
        in (
            "execution.succeeded",
            "execution.reconciled_succeeded",
            "execution.verification_discrepancy",
        )
        for ev in audit_events
    )


def evaluate_strategy_eligibility(
    *,
    strategy: RecoveryAction,
    execution: Execution,
    attempts: Sequence[ExecutionAttempt],
    audit_events: Sequence[AuditEvent],
    diagnosis: DiagnosisResult,
    capabilities: AdapterCapabilities | None,
    max_retry_attempts: int,
) -> StrategyEvaluation:
    """Evaluate strategy-specific prerequisites strictly and fail closed."""
    ordered = sorted(attempts, key=lambda item: (item.attempt_number, str(item.id)))
    latest_attempt = ordered[-1] if ordered else None
    prior_attempts = ordered[:-1] if len(ordered) > 1 else []
    attempt_count = len(ordered)
    latest_recon = latest_reconciliation_event_for_attempt(audit_events, latest_attempt)
    confirmed_failed_ids = reconciled_failed_attempt_ids(audit_events)
    confirmed_absent_ids = reconciled_absent_attempt_ids(audit_events)

    if diagnosis.execution_id != execution.id or diagnosis.action_id != execution.action_id:
        return StrategyEvaluation(
            eligible=False,
            force_human_approval=False,
            capability_assessment=_build_capability_assessment(capabilities, satisfied=False),
            reasons=(
                EligibilityReason(
                    code="DIAGNOSIS_CONTEXT_MISMATCH",
                    message="Diagnosis identifiers do not match the persisted execution.",
                ),
            ),
            attempt_count=attempt_count,
            max_retry_attempts=max_retry_attempts if strategy is RecoveryAction.RETRY else None,
        )

    # ---- RETRY ----
    if strategy is RecoveryAction.RETRY:
        if attempt_count >= max_retry_attempts:
            return StrategyEvaluation(
                eligible=False,
                force_human_approval=False,
                capability_assessment=_build_capability_assessment(capabilities, satisfied=False),
                reasons=(
                    EligibilityReason(
                        code="MAX_RETRY_ATTEMPTS_EXCEEDED",
                        message=(
                            f"Total attempt count ({attempt_count}) has reached "
                            f"recovery_max_retry_attempts ({max_retry_attempts})."
                        ),
                    ),
                ),
                attempt_count=attempt_count,
                max_retry_attempts=max_retry_attempts,
            )

        if execution.status == ExecutionState.SUCCEEDED.value or execution.verified_at is not None:
            return StrategyEvaluation(
                eligible=False,
                force_human_approval=False,
                capability_assessment=_build_capability_assessment(capabilities, satisfied=False),
                reasons=(
                    EligibilityReason(
                        code="EXECUTION_ALREADY_SUCCEEDED",
                        message="Retry is prohibited for an execution that already succeeded.",
                    ),
                ),
                attempt_count=attempt_count,
                max_retry_attempts=max_retry_attempts,
            )

        if _has_contradictory_retry_history(
            execution=execution,
            attempts=ordered,
            audit_events=audit_events,
            diagnosis=diagnosis,
        ):
            return StrategyEvaluation(
                eligible=False,
                force_human_approval=False,
                capability_assessment=_build_capability_assessment(capabilities, satisfied=False),
                reasons=(
                    EligibilityReason(
                        code="RETRY_BLOCKED_BY_CONTRADICTORY_EVIDENCE",
                        message=(
                            "Contradictory execution, external reference, or verification "
                            "discrepancy evidence prohibits retry."
                        ),
                    ),
                ),
                attempt_count=attempt_count,
                max_retry_attempts=max_retry_attempts,
            )

        if latest_attempt is None:
            return StrategyEvaluation(
                eligible=False,
                force_human_approval=False,
                capability_assessment=_build_capability_assessment(capabilities, satisfied=False),
                reasons=(
                    EligibilityReason(
                        code="RETRY_INSUFFICIENT_EVIDENCE",
                        message="No execution attempts exist; retry prerequisites are unmet.",
                    ),
                ),
                attempt_count=attempt_count,
                max_retry_attempts=max_retry_attempts,
            )

        # Path A: Confirmed zero-side-effect FAILED outcome.
        if (
            execution.status == ExecutionState.FAILED.value
            and latest_attempt.status == ExecutionAttemptStatus.FAILED.value
            and diagnosis.certainty is FailureCertainty.CONFIRMED_NO_SIDE_EFFECT
            and diagnosis.may_have_executed is False
        ):
            # Prior unresolved ambiguous attempt blocks retry even if latest is FAILED.
            if any(
                att.status in _AMBIGUOUS_PRIOR_STATUSES and str(att.id) not in confirmed_failed_ids
                for att in prior_attempts
            ):
                return StrategyEvaluation(
                    eligible=False,
                    force_human_approval=False,
                    capability_assessment=_build_capability_assessment(
                        capabilities, satisfied=False
                    ),
                    reasons=(
                        EligibilityReason(
                            code="RETRY_BLOCKED_BY_PRIOR_AMBIGUOUS_ATTEMPT",
                            message="An earlier unresolved attempt prevents safe retry.",
                        ),
                    ),
                    attempt_count=attempt_count,
                    max_retry_attempts=max_retry_attempts,
                )

            if capabilities is None or not capabilities.supports_retry_after_failed:
                return StrategyEvaluation(
                    eligible=False,
                    force_human_approval=False,
                    capability_assessment=_build_capability_assessment(
                        capabilities, satisfied=False
                    ),
                    reasons=(
                        EligibilityReason(
                            code="CAPABILITY_RETRY_AFTER_FAILED_UNSUPPORTED",
                            message="Adapter does not guarantee supports_retry_after_failed.",
                        ),
                    ),
                    attempt_count=attempt_count,
                    max_retry_attempts=max_retry_attempts,
                )

            return StrategyEvaluation(
                eligible=True,
                force_human_approval=False,
                capability_assessment=_build_capability_assessment(capabilities, satisfied=True),
                reasons=(
                    EligibilityReason(
                        code="RETRY_ELIGIBLE_CONFIRMED_FAILED",
                        message=(
                            "Confirmed zero-side-effect failure with supports_retry_after_failed."
                        ),
                    ),
                ),
                attempt_count=attempt_count,
                max_retry_attempts=max_retry_attempts,
            )

        # Path B: Authoritative ABSENT established by reconciliation.
        if (
            execution.status == ExecutionState.UNKNOWN.value
            and latest_recon == "execution.reconciliation_absent"
        ):
            # Every earlier ambiguous attempt must be authoritatively resolved as FAILED or
            # ABSENT before a new retry may proceed.
            resolved_prior_ids = confirmed_failed_ids | confirmed_absent_ids
            if any(
                att.status in _AMBIGUOUS_PRIOR_STATUSES and str(att.id) not in resolved_prior_ids
                for att in prior_attempts
            ):
                return StrategyEvaluation(
                    eligible=False,
                    force_human_approval=False,
                    capability_assessment=_build_capability_assessment(
                        capabilities, satisfied=False
                    ),
                    reasons=(
                        EligibilityReason(
                            code="RETRY_BLOCKED_BY_PRIOR_AMBIGUOUS_ATTEMPT",
                            message="An earlier unresolved attempt prevents safe retry.",
                        ),
                    ),
                    attempt_count=attempt_count,
                    max_retry_attempts=max_retry_attempts,
                )

            if capabilities is None or not (
                capabilities.supports_outcome_lookup
                and capabilities.supports_authoritative_absence
                and capabilities.supports_retry_after_absent
            ):
                return StrategyEvaluation(
                    eligible=False,
                    force_human_approval=False,
                    capability_assessment=_build_capability_assessment(
                        capabilities, satisfied=False
                    ),
                    reasons=(
                        EligibilityReason(
                            code="CAPABILITY_RETRY_AFTER_ABSENT_UNSUPPORTED",
                            message=(
                                "Authoritative-absence retry requires supports_outcome_lookup, "
                                "supports_authoritative_absence, and supports_retry_after_absent."
                            ),
                        ),
                    ),
                    attempt_count=attempt_count,
                    max_retry_attempts=max_retry_attempts,
                )

            return StrategyEvaluation(
                eligible=True,
                force_human_approval=False,
                capability_assessment=_build_capability_assessment(capabilities, satisfied=True),
                reasons=(
                    EligibilityReason(
                        code="RETRY_ELIGIBLE_AUTHORITATIVE_ABSENT",
                        message=(
                            "Authoritative reconciliation confirmed absence and adapter supports "
                            "safe retry after absent."
                        ),
                    ),
                ),
                attempt_count=attempt_count,
                max_retry_attempts=max_retry_attempts,
            )

        # Timeout / UNKNOWN / STARTED without authoritative absence -> never retry.
        if (
            latest_attempt.status
            in (
                ExecutionAttemptStatus.TIMEOUT.value,
                ExecutionAttemptStatus.UNKNOWN.value,
                ExecutionAttemptStatus.STARTED.value,
            )
            or diagnosis.certainty is FailureCertainty.POTENTIALLY_EXECUTED
        ):
            return StrategyEvaluation(
                eligible=False,
                force_human_approval=False,
                capability_assessment=_build_capability_assessment(capabilities, satisfied=False),
                reasons=(
                    EligibilityReason(
                        code="RETRY_UNSAFE_AMBIGUOUS_OUTCOME",
                        message=(
                            "Timeout, UNKNOWN, or potentially executed outcome without "
                            "authoritative absence is never eligible for retry."
                        ),
                    ),
                ),
                attempt_count=attempt_count,
                max_retry_attempts=max_retry_attempts,
            )

        return StrategyEvaluation(
            eligible=False,
            force_human_approval=False,
            capability_assessment=_build_capability_assessment(capabilities, satisfied=False),
            reasons=(
                EligibilityReason(
                    code="RETRY_INSUFFICIENT_EVIDENCE",
                    message=(
                        "Available evidence does not satisfy confirmed zero-side-effect "
                        "or authoritative-absence retry prerequisites."
                    ),
                ),
            ),
            attempt_count=attempt_count,
            max_retry_attempts=max_retry_attempts,
        )

    # ---- RECONCILE ----
    if strategy is RecoveryAction.RECONCILE:
        if capabilities is None or not capabilities.supports_outcome_lookup:
            return StrategyEvaluation(
                eligible=False,
                force_human_approval=False,
                capability_assessment=_build_capability_assessment(capabilities, satisfied=False),
                reasons=(
                    EligibilityReason(
                        code="CAPABILITY_OUTCOME_LOOKUP_UNSUPPORTED",
                        message="Adapter does not support outcome lookup for reconciliation.",
                    ),
                ),
            )
        reconcilable = execution.status in (
            ExecutionState.UNKNOWN.value,
            ExecutionState.RECONCILING.value,
        ) or (
            latest_attempt is not None
            and latest_attempt.status
            in (
                ExecutionAttemptStatus.TIMEOUT.value,
                ExecutionAttemptStatus.UNKNOWN.value,
                ExecutionAttemptStatus.STARTED.value,
            )
            and execution.status != ExecutionState.SUCCEEDED.value
        )
        if not reconcilable:
            return StrategyEvaluation(
                eligible=False,
                force_human_approval=False,
                capability_assessment=_build_capability_assessment(capabilities, satisfied=True),
                reasons=(
                    EligibilityReason(
                        code="RECONCILIATION_NOT_APPLICABLE",
                        message="Execution outcome is not uncertain or pending reconciliation.",
                    ),
                ),
            )
        return StrategyEvaluation(
            eligible=True,
            force_human_approval=False,
            capability_assessment=_build_capability_assessment(capabilities, satisfied=True),
            reasons=(
                EligibilityReason(
                    code="RECONCILE_ELIGIBLE",
                    message="Execution is uncertain and adapter supports outcome lookup.",
                ),
            ),
        )

    # ---- COMPENSATE ----
    if strategy is RecoveryAction.COMPENSATE:
        # Existing AdapterCapabilities contract has no compensation capability flag -> fail closed.
        # Compensation also unconditionally requires human approval in the MVP.
        return StrategyEvaluation(
            eligible=False,
            force_human_approval=True,
            capability_assessment=_build_capability_assessment(capabilities, satisfied=False),
            reasons=(
                EligibilityReason(
                    code="COMPENSATE_ALWAYS_REQUIRES_APPROVAL",
                    message="Compensation always requires human approval in the MVP.",
                ),
                EligibilityReason(
                    code="CAPABILITY_COMPENSATION_UNSUPPORTED",
                    message=(
                        "Existing adapter contract defines no compensation capability; "
                        "failing closed."
                    ),
                ),
            ),
        )

    # ---- WAIT ----
    if strategy is RecoveryAction.WAIT:
        return StrategyEvaluation(
            eligible=True,
            force_human_approval=False,
            capability_assessment=_build_capability_assessment(capabilities, satisfied=True),
            reasons=(
                EligibilityReason(
                    code="WAIT_DEFERRED_DECISION",
                    message="WAIT defers recovery without executing external operations.",
                ),
            ),
        )

    # ---- ESCALATE ----
    if strategy is RecoveryAction.ESCALATE:
        return StrategyEvaluation(
            eligible=True,
            force_human_approval=False,
            capability_assessment=_build_capability_assessment(capabilities, satisfied=True),
            reasons=(
                EligibilityReason(
                    code="ESCALATE_FOR_OPERATOR_INTERVENTION",
                    message="Escalation routes the execution to operator intervention.",
                ),
            ),
        )

    # ---- NO_ACTION ----
    if strategy is RecoveryAction.NO_ACTION:
        clean_success = (
            execution.status == ExecutionState.SUCCEEDED.value
            and diagnosis.category is not FailureCategory.VERIFICATION_DISCREPANCY
            and diagnosis.certainty is not FailureCertainty.CONFIRMED_EXECUTED_INCONSISTENT
            and not any(
                ev.event_type == "execution.verification_discrepancy" for ev in audit_events
            )
        )
        clean_confirmed_failure = (
            execution.status == ExecutionState.FAILED.value
            and diagnosis.certainty is FailureCertainty.CONFIRMED_NO_SIDE_EFFECT
            and diagnosis.may_have_executed is False
        )
        if not (clean_success or clean_confirmed_failure):
            return StrategyEvaluation(
                eligible=False,
                force_human_approval=False,
                capability_assessment=_build_capability_assessment(capabilities, satisfied=False),
                reasons=(
                    EligibilityReason(
                        code="NO_ACTION_UNSAFE_OR_INCOMPLETE_EVIDENCE",
                        message=(
                            "Incomplete, ambiguous, or inconsistent evidence cannot be "
                            "converted into NO_ACTION."
                        ),
                    ),
                ),
            )
        return StrategyEvaluation(
            eligible=True,
            force_human_approval=False,
            capability_assessment=_build_capability_assessment(capabilities, satisfied=True),
            reasons=(
                EligibilityReason(
                    code="NO_ACTION_ELIGIBLE",
                    message="Persisted evidence confirms no further recovery action is required.",
                ),
            ),
        )

    return StrategyEvaluation(
        eligible=False,
        force_human_approval=False,
        capability_assessment=_build_capability_assessment(capabilities, satisfied=False),
        reasons=(
            EligibilityReason(
                code="UNSUPPORTED_RECOVERY_STRATEGY",
                message="Recovery strategy is not recognized.",
            ),
        ),
    )
