"""Deterministic FailureCauseAnalyzer producing evidence-backed, sanitized explanations.

Zero LLM usage. Never invents root causes, never claims a timed-out operation failed,
and never authorizes retries or recovery actions.
"""

from __future__ import annotations

from app.modules.diagnosis.schemas import (
    FailureAnalysis,
    FailureClassification,
    SanitizedFailureEvidence,
)


class FailureCauseAnalyzer:
    """Builds concise, strictly evidence-grounded summaries from classification output."""

    def analyze(
        self,
        evidence: SanitizedFailureEvidence,
        classification: FailureClassification,
    ) -> FailureAnalysis:
        """Synthesize a deterministic FailureAnalysis from collected evidence."""
        summary = self._build_summary(evidence, classification)
        return FailureAnalysis(
            execution_id=evidence.execution_id,
            action_id=evidence.action_id,
            category=classification.category,
            severity=classification.severity,
            certainty=classification.certainty,
            summary=summary,
            evidence=evidence.evidence_items,
            may_have_executed=classification.may_have_executed,
            latest_attempt_id=evidence.latest_attempt_id,
            latest_attempt_number=evidence.latest_attempt_number,
            classification_rule=classification.classification_rule,
        )

    def _build_summary(
        self,
        evidence: SanitizedFailureEvidence,
        classification: FailureClassification,
    ) -> str:
        rule = classification.classification_rule
        attempt_num = evidence.latest_attempt_number

        if rule == "verification_discrepancy_after_success":
            if evidence.discrepancies:
                fields = ", ".join(sorted({d.field_name for d in evidence.discrepancies}))
                return (
                    "Execution succeeded at the provider, but independent post-execution "
                    f"verification detected a discrepancy on field(s): {fields}. "
                    "The business operation executed with an inconsistent result."
                )
            return (
                "Execution succeeded at the provider, but an append-only verification "
                "discrepancy event was recorded. The business operation executed with an "
                "inconsistent result."
            )

        if rule == "verification_discrepancy_contradictory_state":
            return (
                "A verification discrepancy audit event exists alongside a non-SUCCEEDED "
                f"execution state ({evidence.execution_status}). Evidence is contradictory "
                "and side effects cannot be ruled out."
            )

        if rule == "missing_attempt_unknown_execution":
            return (
                "Execution is in UNKNOWN state and no execution attempt records exist. "
                "Available evidence is insufficient to confirm whether execution occurred."
            )

        if rule == "missing_attempt":
            return (
                f"Execution is in {evidence.execution_status} state with no recorded execution "
                "attempt. Evidence is insufficient for a reliable root-cause conclusion."
            )

        if rule == "stale_started_attempt":
            return (
                f"Attempt {attempt_num} remained in STARTED status past the configured stale "
                "deadline. The external operation may have already executed before interruption."
            )

        if rule == "attempt_in_progress":
            return (
                f"Attempt {attempt_num} is still in STARTED status. Outcome is not finalized "
                "and the operation may have executed."
            )

        if rule == "timeout_later_reconciled_failed":
            return (
                f"Attempt {attempt_num} timed out, and a later reconciliation event recorded "
                "execution failure. Because the original attempt status is TIMEOUT, "
                "evidence does not satisfy confirmed pre-side-effect failure criteria."
            )

        if rule == "timeout_later_reconciled_succeeded":
            return (
                f"Attempt {attempt_num} timed out, and a later reconciliation event confirmed "
                "the execution succeeded at the provider with no recorded verification discrepancy."
            )

        if rule == "attempt_timeout":
            return (
                f"Attempt {attempt_num} timed out waiting for the provider response. "
                "A timeout does not confirm failure; the business operation may have executed."
            )

        if rule == "unknown_later_reconciled_failed":
            return (
                f"Attempt {attempt_num} ended with UNKNOWN status, and a later reconciliation "
                "event recorded failure. Because the attempt did not report a confirmed "
                "pre-side-effect rejection, zero-side-effect certainty is not asserted."
            )

        if rule == "unknown_later_reconciled_succeeded":
            return (
                f"Attempt {attempt_num} ended with UNKNOWN status, and a later reconciliation "
                "event confirmed the execution succeeded at the provider."
            )

        if rule == "attempt_unknown":
            if evidence.error_type == "MalformedAdapterResult":
                return (
                    f"Attempt {attempt_num} returned a malformed adapter result; "
                    "outcome is UNKNOWN and the business operation may have executed."
                )
            if evidence.error_type is not None:
                return (
                    f"Attempt {attempt_num} ended with UNKNOWN status "
                    f"(error_type={evidence.error_type}). The business operation may have executed."
                )
            return (
                f"Attempt {attempt_num} ended with UNKNOWN status without a recognized structured "
                "error type. The business operation may have executed."
            )

        if rule == "no_failure_recorded":
            return (
                f"Attempt {attempt_num} and execution both show SUCCEEDED with no recorded "
                "failure or verification discrepancy."
            )

        if rule == "succeeded_attempt_contradictory_execution":
            return (
                f"Attempt {attempt_num} recorded SUCCEEDED, but execution status is "
                f"{evidence.execution_status}. Conflicting records prevent reliable diagnosis."
            )

        if rule == "failed_attempt_ambiguous_5xx":
            return (
                f"Attempt {attempt_num} recorded an ambiguous server error (5xx / provider "
                "unavailable). Side effects cannot be ruled out; the operation may have executed."
            )

        if rule == "failed_attempt_ambiguous_timeout":
            return (
                f"Attempt {attempt_num} carried a timeout error_type ({evidence.error_type}) "
                "despite FAILED status. Timeouts never confirm zero side effects."
            )

        if rule == "failed_attempt_ambiguous_connection":
            return (
                f"Attempt {attempt_num} carried a connection-failure error_type "
                f"({evidence.error_type}). The operation may have executed before the drop."
            )

        if rule == "contradictory_evidence_blocks_confirmed_failure":
            return (
                f"Attempt {attempt_num} recorded FAILED, but contradictory evidence exists across "
                "execution state, prior attempts, external references, or audit history. "
                "Zero-side-effect certainty cannot be confirmed."
            )

        if rule == "missing_structured_error_type":
            return (
                f"Attempt {attempt_num} recorded FAILED without a valid allowlisted structured "
                "error_type. Zero-side-effect certainty cannot be established."
            )

        if rule == "unrecognized_structured_error_type":
            return (
                f"Attempt {attempt_num} recorded FAILED with an unrecognized error_type "
                f"({evidence.error_type}). Evidence is insufficient to confirm zero side effects."
            )

        if rule == "confirmed_allowlisted_pre_side_effect_failure":
            return (
                f"Attempt {attempt_num} and execution both recorded definitive FAILED with "
                f"allowlisted pre-side-effect error_type={evidence.error_type} and no "
                "contradictory evidence."
            )

        return (
            "Persisted execution evidence is insufficient or unsupported for a reliable "
            "failure diagnosis; side effects cannot be ruled out."
        )
