"""Read-only, allowlist-sanitized evidence collector for failure diagnosis.

Security invariants:
- Never reads or returns ``executions.idempotency_key`` or ``action_requests.idempotency_key``.
- Never reads or returns ``requested_payload``, ``context``, or ``policy_snapshot``.
- Never reads, matches, or returns ``error_message`` strings from any record.
- Never copies ``claim_token``, ``safe_summary``, credentials, or arbitrary metadata.
- Never mutates any ORM record or database table.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from app.core.enums import ExecutionAttemptStatus
from app.db.models.action_request import ActionRequest
from app.db.models.audit_event import AuditEvent
from app.db.models.execution import Execution
from app.db.models.execution_attempt import ExecutionAttempt
from app.modules.diagnosis.schemas import (
    EvidenceItem,
    PriorAttemptSummary,
    SanitizedDiscrepancyEvidence,
    SanitizedFailureEvidence,
)
from app.modules.execution.adapters.base import VerificationReasonCode

_ERROR_TYPE_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_FIELD_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_ADAPTER_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")
_SAFE_EXTERNAL_REF_PATTERN = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")
_MAX_LIST_ITEMS = 20

_RELEVANT_AUDIT_EVENT_TYPES = frozenset(
    {
        "execution.started",
        "execution.succeeded",
        "execution.failed",
        "execution.outcome_unknown",
        "execution.reconciliation_attempted",
        "execution.reconciled_succeeded",
        "execution.reconciled_failed",
        "execution.reconciliation_absent",
        "execution.reconciliation_indeterminate",
        "execution.escalated",
        "execution.verification_attempted",
        "execution.verified",
        "execution.verification_discrepancy",
        "execution.verification_indeterminate",
        "execution.verification_exhausted",
    }
)

_RECONCILIATION_OUTCOME_EVENTS = frozenset(
    {
        "execution.reconciled_succeeded",
        "execution.reconciled_failed",
        "execution.reconciliation_absent",
        "execution.reconciliation_indeterminate",
    }
)

_VALID_VERIFICATION_REASONS = frozenset(code.value for code in VerificationReasonCode)


def _sanitize_error_type(raw: object) -> tuple[str | None, bool]:
    """Return (sanitized_token, had_invalid_format) without retaining raw values."""
    if raw is None:
        return None, False
    if isinstance(raw, str) and _ERROR_TYPE_PATTERN.fullmatch(raw):
        return raw, False
    return None, True


def _sanitize_external_reference(raw: object) -> tuple[str | None, bool]:
    """Return (safe_ref_or_none, has_external_reference)."""
    if raw is None:
        return None, False
    if not isinstance(raw, str):
        return None, True
    stripped = raw.strip()
    if not stripped:
        return None, False
    if _SAFE_EXTERNAL_REF_PATTERN.fullmatch(stripped):
        return stripped, True
    # Reference exists (relevant for side-effect checks) but value is unsafe to expose.
    return None, True


def _sanitize_http_status(metadata: object) -> int | None:
    if not isinstance(metadata, dict):
        return None
    raw = metadata.get("http_status")
    if isinstance(raw, bool) or not isinstance(raw, int):
        return None
    if 100 <= raw <= 599:
        return raw
    return None


def _sanitize_adapter_name(metadata: object) -> str | None:
    if not isinstance(metadata, dict):
        return None
    raw = metadata.get("adapter")
    if isinstance(raw, str) and _ADAPTER_NAME_PATTERN.fullmatch(raw):
        return raw
    return None


def _ensure_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _extract_discrepancies(event_data: object) -> tuple[SanitizedDiscrepancyEvidence, ...]:
    if not isinstance(event_data, dict):
        return ()
    raw_items = event_data.get("discrepancies")
    if not isinstance(raw_items, list):
        return ()
    results: list[SanitizedDiscrepancyEvidence] = []
    for item in raw_items[:_MAX_LIST_ITEMS]:
        if not isinstance(item, dict):
            continue
        field_name = item.get("field_name")
        reason_code = item.get("reason_code")
        if (
            isinstance(field_name, str)
            and _FIELD_NAME_PATTERN.fullmatch(field_name)
            and isinstance(reason_code, str)
            and reason_code in _VALID_VERIFICATION_REASONS
        ):
            results.append(
                SanitizedDiscrepancyEvidence(
                    field_name=field_name,
                    reason_code=reason_code,
                )
            )
    return tuple(results)


def _extract_checked_fields(event_data: object) -> tuple[str, ...]:
    if not isinstance(event_data, dict):
        return ()
    raw_fields = event_data.get("checked_fields")
    if not isinstance(raw_fields, list):
        return ()
    safe_fields: list[str] = []
    for item in raw_fields[:_MAX_LIST_ITEMS]:
        if (
            isinstance(item, str)
            and _FIELD_NAME_PATTERN.fullmatch(item)
            and item not in safe_fields
        ):
            safe_fields.append(item)
    return tuple(sorted(safe_fields))


class FailureEvidenceCollector:
    """Collects strictly allowlisted, read-only evidence from persisted execution records."""

    def collect(
        self,
        *,
        action: ActionRequest,
        execution: Execution,
        attempts: Sequence[ExecutionAttempt],
        audit_events: Sequence[AuditEvent],
        now: datetime | None = None,
        stale_after_seconds: float | None = None,
    ) -> SanitizedFailureEvidence:
        """Build a sanitized ``SanitizedFailureEvidence`` snapshot without side effects."""
        ordered_attempts = sorted(attempts, key=lambda item: (item.attempt_number, str(item.id)))
        latest_attempt = ordered_attempts[-1] if ordered_attempts else None
        prior_raw = ordered_attempts[:-1] if len(ordered_attempts) > 1 else []

        # Filter and sort relevant append-only audit events chronologically first so
        # attempt-scoped reconciliation outcomes can be attributed strictly to each attempt.
        relevant_events = sorted(
            (ev for ev in audit_events if ev.event_type in _RELEVANT_AUDIT_EVENT_TYPES),
            key=lambda ev: (
                _ensure_utc(ev.created_at) or datetime.min.replace(tzinfo=UTC),
                str(ev.id),
            ),
        )
        audit_types = tuple(ev.event_type for ev in relevant_events)

        reconciled_failed_ids: set[str] = set()
        for ev in relevant_events:
            if ev.event_type == "execution.reconciled_failed" and isinstance(ev.event_data, dict):
                raw_att_id = ev.event_data.get("reconciled_attempt_id")
                if isinstance(raw_att_id, str) and raw_att_id.strip():
                    reconciled_failed_ids.add(raw_att_id.strip())

        # External reference presence across execution and all attempts is side-effect evidence.
        safe_ext_ref, exec_has_ext_ref = _sanitize_external_reference(execution.external_reference)
        has_any_ext_ref = exec_has_ext_ref

        prior_summaries: list[PriorAttemptSummary] = []
        for attempt in prior_raw:
            p_err_type, _ = _sanitize_error_type(attempt.error_type)
            _, p_has_ext = _sanitize_external_reference(attempt.external_reference)
            if p_has_ext:
                has_any_ext_ref = True
            prior_summaries.append(
                PriorAttemptSummary(
                    attempt_id=attempt.id,
                    attempt_number=attempt.attempt_number,
                    status=attempt.status,
                    error_type=p_err_type,
                    has_external_reference=p_has_ext,
                    reconciled_failed=(str(attempt.id) in reconciled_failed_ids),
                )
            )

        error_type: str | None = None
        has_unrecognized_format = False
        http_status: int | None = None
        adapter_name: str | None = None
        is_stale_started = False

        if latest_attempt is not None:
            error_type, has_unrecognized_format = _sanitize_error_type(latest_attempt.error_type)
            http_status = _sanitize_http_status(latest_attempt.response_metadata)
            adapter_name = _sanitize_adapter_name(latest_attempt.response_metadata)
            latest_safe_ref, latest_has_ext = _sanitize_external_reference(
                latest_attempt.external_reference
            )
            if latest_has_ext:
                has_any_ext_ref = True
            if safe_ext_ref is None and latest_safe_ref is not None:
                safe_ext_ref = latest_safe_ref

            if (
                latest_attempt.status == ExecutionAttemptStatus.STARTED.value
                and now is not None
                and stale_after_seconds is not None
                and stale_after_seconds >= 0
            ):
                started_utc = _ensure_utc(latest_attempt.started_at)
                now_utc = _ensure_utc(now)
                if (
                    started_utc is not None
                    and now_utc is not None
                    and now_utc - started_utc >= timedelta(seconds=stale_after_seconds)
                ):
                    is_stale_started = True

        # If there are no attempts, still allow safe inspection of execution.error["error_type"]
        # for diagnostic context only (Rule 2 always fails closed with INSUFFICIENT_EVIDENCE).
        if latest_attempt is None and isinstance(execution.error, dict):
            exec_err_type, exec_err_invalid = _sanitize_error_type(
                execution.error.get("error_type")
            )
            if exec_err_type is not None:
                error_type = exec_err_type
            elif exec_err_invalid:
                has_unrecognized_format = True

        latest_attempt_id_str = str(latest_attempt.id) if latest_attempt is not None else None
        latest_recon_event: str | None = None
        has_succeeded_audit = False
        has_recon_succeeded = False
        has_recon_failed = False
        has_recon_absent = False
        has_recon_indeterminate = False
        has_verification_discrepancy = False
        has_verification_indeterminate = False
        has_verification_exhausted = False
        has_stale_audit = False
        discrepancies: list[SanitizedDiscrepancyEvidence] = []
        checked_fields: list[str] = []

        for ev in relevant_events:
            ev_type = ev.event_type
            ev_reconciled_attempt_id = (
                ev.event_data.get("reconciled_attempt_id")
                if isinstance(ev.event_data, dict)
                else None
            )
            matches_latest_attempt = (
                latest_attempt_id_str is not None
                and isinstance(ev_reconciled_attempt_id, str)
                and ev_reconciled_attempt_id == latest_attempt_id_str
            )
            if ev_type == "execution.succeeded":
                has_succeeded_audit = True
            elif ev_type == "execution.reconciled_succeeded":
                has_succeeded_audit = True
                has_recon_succeeded = True
                if matches_latest_attempt:
                    latest_recon_event = ev_type
            elif ev_type == "execution.reconciled_failed":
                has_recon_failed = True
                if matches_latest_attempt:
                    latest_recon_event = ev_type
            elif ev_type == "execution.reconciliation_absent":
                has_recon_absent = True
                if matches_latest_attempt:
                    latest_recon_event = ev_type
            elif ev_type == "execution.reconciliation_indeterminate":
                has_recon_indeterminate = True
                if matches_latest_attempt:
                    latest_recon_event = ev_type
            elif ev_type == "execution.verification_discrepancy":
                has_verification_discrepancy = True
                for disc in _extract_discrepancies(ev.event_data):
                    if disc not in discrepancies and len(discrepancies) < _MAX_LIST_ITEMS:
                        discrepancies.append(disc)
                for field in _extract_checked_fields(ev.event_data):
                    if field not in checked_fields and len(checked_fields) < _MAX_LIST_ITEMS:
                        checked_fields.append(field)
            elif ev_type == "execution.verification_indeterminate":
                has_verification_indeterminate = True
            elif ev_type == "execution.verification_exhausted":
                has_verification_exhausted = True
            elif ev_type == "execution.outcome_unknown" and (
                isinstance(ev.event_data, dict)
                and ev.event_data.get("trigger") == "stale_attempt_detected"
            ):
                has_stale_audit = True

        # Build concise, safe EvidenceItem references strictly from sanitized facts.
        evidence_items: list[EvidenceItem] = [
            EvidenceItem(
                source="execution",
                code="EXECUTION_STATUS",
                detail=f"execution_status={execution.status}",
            ),
            EvidenceItem(
                source="action",
                code="ACTION_STATUS",
                detail=f"action_status={action.status}",
            ),
        ]
        if latest_attempt is not None:
            evidence_items.append(
                EvidenceItem(
                    source="attempt",
                    code="LATEST_ATTEMPT_STATUS",
                    detail=f"attempt_number={latest_attempt.attempt_number};status={latest_attempt.status}",
                )
            )
            if error_type is not None:
                evidence_items.append(
                    EvidenceItem(
                        source="attempt",
                        code="ERROR_TYPE",
                        detail=f"error_type={error_type}",
                    )
                )
            elif has_unrecognized_format:
                evidence_items.append(
                    EvidenceItem(
                        source="attempt",
                        code="ERROR_TYPE_INVALID_FORMAT",
                        detail="structured error_type rejected by allowlist pattern",
                    )
                )
            if http_status is not None:
                evidence_items.append(
                    EvidenceItem(
                        source="attempt",
                        code="HTTP_STATUS",
                        detail=f"http_status={http_status}",
                    )
                )
            if is_stale_started:
                evidence_items.append(
                    EvidenceItem(
                        source="attempt",
                        code="STALE_STARTED_ATTEMPT",
                        detail=(
                            f"attempt_number={latest_attempt.attempt_number} exceeded stale window"
                        ),
                    )
                )
        else:
            evidence_items.append(
                EvidenceItem(
                    source="attempt",
                    code="MISSING_ATTEMPT",
                    detail="no execution_attempt records exist for this execution",
                )
            )

        if has_any_ext_ref:
            evidence_items.append(
                EvidenceItem(
                    source="execution",
                    code="EXTERNAL_REFERENCE_PRESENT",
                    detail=(
                        f"external_reference={safe_ext_ref}"
                        if safe_ext_ref is not None
                        else "external_reference recorded (redacted)"
                    ),
                )
            )

        for summary in prior_summaries:
            evidence_items.append(
                EvidenceItem(
                    source="attempt",
                    code="PRIOR_ATTEMPT_STATUS",
                    detail=f"attempt_number={summary.attempt_number};status={summary.status}",
                )
            )

        for ev_type in _RECONCILIATION_OUTCOME_EVENTS:
            if ev_type in audit_types:
                evidence_items.append(
                    EvidenceItem(
                        source="audit",
                        code="RECONCILIATION_EVENT",
                        detail=f"event_type={ev_type}",
                    )
                )

        if has_succeeded_audit:
            evidence_items.append(
                EvidenceItem(
                    source="audit",
                    code="SUCCEEDED_AUDIT_EVENT",
                    detail="persisted execution success event present",
                )
            )

        if has_verification_discrepancy:
            if discrepancies:
                for disc in discrepancies:
                    evidence_items.append(
                        EvidenceItem(
                            source="audit",
                            code="VERIFICATION_DISCREPANCY",
                            detail=f"field={disc.field_name};reason={disc.reason_code}",
                        )
                    )
            else:
                evidence_items.append(
                    EvidenceItem(
                        source="audit",
                        code="VERIFICATION_DISCREPANCY",
                        detail="verification discrepancy audit event present",
                    )
                )

        if has_verification_indeterminate:
            evidence_items.append(
                EvidenceItem(
                    source="audit",
                    code="VERIFICATION_INDETERMINATE",
                    detail="verification indeterminate audit event present",
                )
            )
        if has_verification_exhausted:
            evidence_items.append(
                EvidenceItem(
                    source="audit",
                    code="VERIFICATION_EXHAUSTED",
                    detail="verification attempts exhausted",
                )
            )
        if has_stale_audit:
            evidence_items.append(
                EvidenceItem(
                    source="audit",
                    code="STALE_ATTEMPT_DETECTED",
                    detail="stale STARTED attempt was previously transitioned to UNKNOWN",
                )
            )

        return SanitizedFailureEvidence(
            execution_id=execution.id,
            action_id=action.id,
            action_status=action.status,
            execution_status=execution.status,
            execution_completed_at=_ensure_utc(execution.completed_at),
            execution_verified_at=_ensure_utc(execution.verified_at),
            external_reference=safe_ext_ref,
            has_external_reference=has_any_ext_ref,
            latest_attempt_id=latest_attempt.id if latest_attempt else None,
            latest_attempt_number=latest_attempt.attempt_number if latest_attempt else None,
            latest_attempt_status=latest_attempt.status if latest_attempt else None,
            latest_attempt_started_at=(
                _ensure_utc(latest_attempt.started_at) if latest_attempt else None
            ),
            latest_attempt_completed_at=(
                _ensure_utc(latest_attempt.completed_at) if latest_attempt else None
            ),
            error_type=error_type,
            has_unrecognized_error_type_format=has_unrecognized_format,
            http_status=http_status,
            adapter_name=adapter_name,
            is_stale_started=is_stale_started,
            prior_attempts=tuple(prior_summaries),
            audit_event_types=audit_types,
            latest_reconciliation_event=latest_recon_event,
            has_succeeded_audit_event=has_succeeded_audit,
            has_reconciliation_succeeded=has_recon_succeeded,
            has_reconciliation_failed=has_recon_failed,
            has_reconciliation_absent=has_recon_absent,
            has_reconciliation_indeterminate=has_recon_indeterminate,
            has_verification_discrepancy=has_verification_discrepancy,
            has_verification_indeterminate=has_verification_indeterminate,
            has_verification_exhausted=has_verification_exhausted,
            has_stale_attempt_audit=has_stale_audit,
            discrepancies=tuple(discrepancies),
            checked_fields=tuple(sorted(checked_fields)),
            evidence_items=tuple(evidence_items),
        )
