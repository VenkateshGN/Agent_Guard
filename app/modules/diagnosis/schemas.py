"""Pydantic v2 schemas and closed failure taxonomy for Week 5 Step 5C diagnosis.

Diagnosis is strictly read-only and evidence-based. These enums and DTOs never
authorize retries or expose secrets, raw payloads, internal idempotency keys,
arbitrary provider error messages, or verification claim tokens.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class FailureCategory(StrEnum):
    """Closed taxonomy of failure modes diagnosed from structured execution evidence."""

    AUTHENTICATION_FAILURE = "AUTHENTICATION_FAILURE"
    AUTHORIZATION_FAILURE = "AUTHORIZATION_FAILURE"
    VALIDATION_FAILURE = "VALIDATION_FAILURE"
    RATE_LIMITED = "RATE_LIMITED"
    PROVIDER_UNAVAILABLE = "PROVIDER_UNAVAILABLE"
    NETWORK_TIMEOUT = "NETWORK_TIMEOUT"
    CONNECTION_FAILURE = "CONNECTION_FAILURE"
    BUSINESS_REJECTION = "BUSINESS_REJECTION"
    VERIFICATION_DISCREPANCY = "VERIFICATION_DISCREPANCY"
    UNKNOWN_FAILURE = "UNKNOWN_FAILURE"


class FailureSeverity(StrEnum):
    """Operational severity assigned deterministically to a diagnosed failure."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class FailureCertainty(StrEnum):
    """Closed side-effect certainty classification produced by FailureClassifier."""

    CONFIRMED_NO_SIDE_EFFECT = "CONFIRMED_NO_SIDE_EFFECT"
    POTENTIALLY_EXECUTED = "POTENTIALLY_EXECUTED"
    CONFIRMED_EXECUTED_INCONSISTENT = "CONFIRMED_EXECUTED_INCONSISTENT"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


class EvidenceItem(BaseModel):
    """One sanitized, structured evidence reference supporting a diagnosis."""

    model_config = ConfigDict(frozen=True)

    source: str
    code: str
    detail: str


class SanitizedDiscrepancyEvidence(BaseModel):
    """Safe verification discrepancy item (never contains adapter safe_summary)."""

    model_config = ConfigDict(frozen=True)

    field_name: str
    reason_code: str


class PriorAttemptSummary(BaseModel):
    """Minimal immutable outcome summary for an earlier execution attempt."""

    model_config = ConfigDict(frozen=True)

    attempt_id: UUID
    attempt_number: int
    status: str
    error_type: str | None = None
    has_external_reference: bool = False
    reconciled_failed: bool = False


class SanitizedFailureEvidence(BaseModel):
    """Allowlisted, read-only evidence snapshot collected from persisted records.

    Explicitly excludes raw payloads, contexts, policy snapshots, credentials,
    internal idempotency keys, verification/reconciliation claim tokens, and
    provider error messages.
    """

    model_config = ConfigDict(frozen=True)

    execution_id: UUID
    action_id: UUID
    action_status: str
    execution_status: str
    execution_completed_at: datetime | None = None
    execution_verified_at: datetime | None = None
    external_reference: str | None = None
    has_external_reference: bool = False

    latest_attempt_id: UUID | None = None
    latest_attempt_number: int | None = None
    latest_attempt_status: str | None = None
    latest_attempt_started_at: datetime | None = None
    latest_attempt_completed_at: datetime | None = None
    error_type: str | None = None
    has_unrecognized_error_type_format: bool = False
    http_status: int | None = None
    adapter_name: str | None = None
    is_stale_started: bool = False

    prior_attempts: tuple[PriorAttemptSummary, ...] = ()
    audit_event_types: tuple[str, ...] = ()
    latest_reconciliation_event: str | None = None
    has_succeeded_audit_event: bool = False
    has_reconciliation_succeeded: bool = False
    has_reconciliation_failed: bool = False
    has_reconciliation_absent: bool = False
    has_reconciliation_indeterminate: bool = False
    has_verification_discrepancy: bool = False
    has_verification_indeterminate: bool = False
    has_verification_exhausted: bool = False
    has_stale_attempt_audit: bool = False
    discrepancies: tuple[SanitizedDiscrepancyEvidence, ...] = ()
    checked_fields: tuple[str, ...] = ()
    evidence_items: tuple[EvidenceItem, ...] = ()


class FailureClassification(BaseModel):
    """Deterministic output produced by FailureClassifier."""

    model_config = ConfigDict(frozen=True)

    category: FailureCategory
    severity: FailureSeverity
    certainty: FailureCertainty
    may_have_executed: bool
    classification_rule: str
    contradictory_evidence: bool = False


class FailureAnalysis(BaseModel):
    """Evidence-backed explanation produced by FailureCauseAnalyzer."""

    model_config = ConfigDict(frozen=True)

    execution_id: UUID
    action_id: UUID
    category: FailureCategory
    severity: FailureSeverity
    certainty: FailureCertainty
    summary: str
    evidence: tuple[EvidenceItem, ...] = ()
    may_have_executed: bool
    latest_attempt_id: UUID | None = None
    latest_attempt_number: int | None = None
    classification_rule: str


class DiagnosisResult(BaseModel):
    """Public read-only API and service response for execution failure diagnosis."""

    execution_id: UUID
    action_id: UUID
    category: FailureCategory
    severity: FailureSeverity
    certainty: FailureCertainty
    summary: str
    evidence: list[EvidenceItem] = Field(default_factory=list)
    may_have_executed: bool
    latest_attempt_number: int | None = None
    diagnosed_at: datetime
