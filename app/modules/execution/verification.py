"""Three-phase post-execution Outcome Verification service with persistent claims.

Strict invariants:
- Never modifies ``Execution.status`` (stays ``SUCCEEDED``) or ``Execution.completed_at``.
- Sets ``Execution.verified_at`` ONLY on validated ``VerificationOutcome.VERIFIED``.
- Persistent claims, leases, and indeterminate backoff live in append-only ``audit_events``.
- ``safe_summary``, raw provider payloads, raw exception messages, ``claim_token``, and
  internal ``executions.idempotency_key`` NEVER enter audit events or API responses.
- Incomplete expected state skips ``adapter.verify()``, creates NO claim, emits exactly one
  ``execution.verification_indeterminate`` event, and escalates ``ActionRequest``.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.enums import ActionState, AuditActorType, ExecutionState
from app.core.exceptions import (
    ConflictError,
    InternalServerError,
    ResourceNotFoundError,
)
from app.core.logging import get_logger
from app.db.base import utc_now
from app.modules.audit.repository import AuditRepository
from app.modules.execution.adapters import (
    DEFAULT_ADAPTER_REGISTRY,
    AdapterRegistry,
    VerificationCommand,
    VerificationDiscrepancy,
    VerificationOutcome,
    VerificationReasonCode,
    VerificationResult,
)
from app.modules.execution.expected_state import ExpectedStateStatus, build_expected_state
from app.modules.execution.repository import ExecutionRepository
from app.modules.execution.schemas import VerificationDiscrepancyItem, VerificationResponse

logger = get_logger(__name__)

_FIELD_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_ERROR_TYPE_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_MAX_VERIFICATION_LIST_LEN = 20

_VERIFICATION_ACTOR_ID = "verification-service"
_CLAIM_EVENT_TYPE = "execution.verification_attempted"
_TERMINAL_VERIFICATION_EVENTS = (
    "execution.verified",
    "execution.verification_discrepancy",
    "execution.verification_indeterminate",
)


def _sanitize_error_type(raw: str | None) -> str:
    if isinstance(raw, str) and _ERROR_TYPE_PATTERN.fullmatch(raw):
        return raw
    return "AdapterError"


def _parse_iso_utc(raw: object) -> datetime | None:
    if not isinstance(raw, str):
        return None
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC)


def validate_verification_result(
    result: object,
    *,
    allowed_fields: frozenset[str],
) -> tuple[
    VerificationOutcome, tuple[str, ...], tuple[VerificationDiscrepancyItem, ...], str | None
]:
    """Strictly validate adapter VerificationResult; malformed results become INDETERMINATE."""
    if not isinstance(result, VerificationResult) or not isinstance(
        result.outcome, VerificationOutcome
    ):
        return VerificationOutcome.INDETERMINATE, (), (), "MalformedVerificationResult"

    if result.outcome in (VerificationOutcome.UNAVAILABLE, VerificationOutcome.INDETERMINATE):
        err_type = _sanitize_error_type(result.error_type) if result.error_type else None
        return result.outcome, (), (), err_type

    # Strict checked_fields validation (format, uniqueness, max count, allowlist).
    raw_checked = result.checked_fields
    if not isinstance(raw_checked, (tuple, list)) or len(raw_checked) > _MAX_VERIFICATION_LIST_LEN:
        return VerificationOutcome.INDETERMINATE, (), (), "MalformedVerificationResult"
    checked_list: list[str] = []
    for item in raw_checked:
        if (
            not isinstance(item, str)
            or not _FIELD_NAME_PATTERN.fullmatch(item)
            or item not in allowed_fields
        ):
            return VerificationOutcome.INDETERMINATE, (), (), "MalformedVerificationResult"
        checked_list.append(item)
    if len(set(checked_list)) != len(checked_list):
        return VerificationOutcome.INDETERMINATE, (), (), "MalformedVerificationResult"
    checked_sorted = tuple(sorted(checked_list))

    # Strict discrepancies validation (closed enum, format, max count, allowlist; discard summary).
    raw_disc = result.discrepancies
    if not isinstance(raw_disc, (tuple, list)) or len(raw_disc) > _MAX_VERIFICATION_LIST_LEN:
        return VerificationOutcome.INDETERMINATE, (), (), "MalformedVerificationResult"
    validated_disc: list[VerificationDiscrepancyItem] = []
    for disc in raw_disc:
        if not isinstance(disc, VerificationDiscrepancy):
            return VerificationOutcome.INDETERMINATE, (), (), "MalformedVerificationResult"
        if (
            not isinstance(disc.field_name, str)
            or not _FIELD_NAME_PATTERN.fullmatch(disc.field_name)
            or disc.field_name not in allowed_fields
        ):
            return VerificationOutcome.INDETERMINATE, (), (), "MalformedVerificationResult"
        if not isinstance(disc.reason_code, VerificationReasonCode):
            return VerificationOutcome.INDETERMINATE, (), (), "MalformedVerificationResult"
        validated_disc.append(
            VerificationDiscrepancyItem(
                field_name=disc.field_name,
                reason_code=disc.reason_code,
            )
        )

    if result.outcome is VerificationOutcome.VERIFIED and validated_disc:
        return VerificationOutcome.INDETERMINATE, (), (), "MalformedVerificationResult"
    if result.outcome is VerificationOutcome.DISCREPANCY and not validated_disc:
        return VerificationOutcome.INDETERMINATE, (), (), "MalformedVerificationResult"

    return result.outcome, checked_sorted, tuple(validated_disc), None


class OutcomeVerificationService:
    """Coordinates independent, lease-protected downstream outcome verification."""

    def __init__(
        self,
        *,
        execution_repo: ExecutionRepository | None = None,
        audit_repo: AuditRepository | None = None,
        adapter_registry: AdapterRegistry | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._repo = execution_repo or ExecutionRepository()
        self._audit_repo = audit_repo or AuditRepository()
        self._registry = adapter_registry or DEFAULT_ADAPTER_REGISTRY
        self._settings = settings

    def _get_settings(self) -> Settings:
        return self._settings if self._settings is not None else get_settings()

    def verify_execution(
        self,
        session: Session,
        *,
        execution_id: UUID,
    ) -> VerificationResponse:
        """Verify a SUCCEEDED, unverified execution using 3-phase persistent claim leasing."""
        settings = self._get_settings()

        # ------------------------------------------------------------------
        # PHASE 1: Lock, validate eligibility, build expected state, claim
        # ------------------------------------------------------------------
        action_id = self._repo.get_execution_action_id(session, execution_id=execution_id)
        if action_id is None:
            raise ResourceNotFoundError(
                "Execution was not found.",
                code="EXECUTION_NOT_FOUND",
            )

        action = self._repo.lock_action_by_id_for_update(session, action_id=action_id)
        if action is None:
            raise ResourceNotFoundError("Execution was not found.", code="EXECUTION_NOT_FOUND")

        execution = self._repo.lock_execution_for_update(
            session,
            execution_id=execution_id,
            action_id=action.id,
        )
        if execution is None:
            raise ResourceNotFoundError("Execution was not found.", code="EXECUTION_NOT_FOUND")

        if (
            execution.status != ExecutionState.SUCCEEDED.value
            or execution.verified_at is not None
            or action.status != ActionState.COMPLETED.value
        ):
            raise ConflictError(
                "Execution is not eligible for verification.",
                code="EXECUTION_NOT_VERIFIABLE",
            )

        adapter = self._registry.get(action.action_type)
        if adapter is None or not adapter.capabilities.supports_outcome_verification:
            return VerificationResponse(
                execution_id=execution.id,
                action_id=action.id,
                outcome=VerificationOutcome.UNAVAILABLE,
                execution_status=ExecutionState(execution.status),
                action_status=ActionState(action.status),
                verified_at=None,
                discrepancies=[],
            )

        expected = build_expected_state(
            action_type=action.action_type,
            requested_payload=action.requested_payload,
            execution_result=execution.result,
            external_reference=execution.external_reference,
        )
        if expected.status in (
            ExpectedStateStatus.NOT_APPLICABLE,
            ExpectedStateStatus.UNSUPPORTED,
        ):
            return VerificationResponse(
                execution_id=execution.id,
                action_id=action.id,
                outcome=VerificationOutcome.UNAVAILABLE,
                execution_status=ExecutionState(execution.status),
                action_status=ActionState(action.status),
                verified_at=None,
                discrepancies=[],
            )

        now = utc_now()
        if expected.status is ExpectedStateStatus.INCOMPLETE:
            try:
                action.status = ActionState.ESCALATED.value
                self._repo.save_execution_and_action(session, execution=execution, action=action)
                self._audit_repo.append(
                    session,
                    event_type="execution.verification_indeterminate",
                    actor_type=AuditActorType.SYSTEM,
                    actor_id=_VERIFICATION_ACTOR_ID,
                    action_id=action.id,
                    execution_id=execution.id,
                    agent_id=action.agent_id,
                    description="Incomplete expected state; verification skipped.",
                    event_data={
                        "execution_id": str(execution.id),
                        "reason_code": "INCOMPLETE_EXPECTED_STATE",
                        "missing_or_invalid_fields": list(expected.missing_or_invalid_fields),
                    },
                    correlation_id=action.correlation_id,
                )
                session.commit()
            except SQLAlchemyError as exc:
                session.rollback()
                logger.error(
                    "Database error escalating incomplete expected state: %s",
                    exc.__class__.__name__,
                    extra={"execution_id": str(execution.id)},
                )
                raise InternalServerError() from exc
            return VerificationResponse(
                execution_id=execution.id,
                action_id=action.id,
                outcome=VerificationOutcome.INDETERMINATE,
                execution_status=ExecutionState.SUCCEEDED,
                action_status=ActionState.ESCALATED,
                verified_at=None,
                discrepancies=[],
            )

        # Check latest claim, active lease, indeterminate backoff, and attempt count.
        latest_claim = self._repo.get_latest_audit_event_by_type(
            session,
            execution_id=execution.id,
            event_type=_CLAIM_EVENT_TYPE,
        )
        attempt_count = self._repo.count_audit_events_by_type(
            session,
            execution_id=execution.id,
            event_type=_CLAIM_EVENT_TYPE,
        )

        if latest_claim is not None:
            prev_token = (latest_claim.event_data or {}).get("claim_token")
            prev_lease_exp = _parse_iso_utc((latest_claim.event_data or {}).get("lease_expires_at"))
            terminal = (
                self._repo.get_terminal_event_for_claim(
                    session,
                    execution_id=execution.id,
                    event_types=_TERMINAL_VERIFICATION_EVENTS,
                    claim_token=str(prev_token),
                )
                if prev_token
                else None
            )
            if terminal is None and prev_lease_exp is not None and prev_lease_exp > now:
                raise ConflictError(
                    "Verification is already in progress for this execution.",
                    code="VERIFICATION_ALREADY_IN_PROGRESS",
                )
            if (
                terminal is not None
                and terminal.event_type == "execution.verification_indeterminate"
            ):
                next_retry_at = _parse_iso_utc((terminal.event_data or {}).get("next_retry_at"))
                if next_retry_at is not None and now < next_retry_at:
                    raise ConflictError(
                        "Verification backoff window is still active.",
                        code="VERIFICATION_BACKOFF_ACTIVE",
                    )

        if attempt_count >= settings.verification_max_attempts:
            try:
                action.status = ActionState.ESCALATED.value
                self._repo.save_execution_and_action(session, execution=execution, action=action)
                self._audit_repo.append(
                    session,
                    event_type="execution.verification_exhausted",
                    actor_type=AuditActorType.SYSTEM,
                    actor_id=_VERIFICATION_ACTOR_ID,
                    action_id=action.id,
                    execution_id=execution.id,
                    agent_id=action.agent_id,
                    description="Verification attempts exhausted; action escalated.",
                    event_data={
                        "execution_id": str(execution.id),
                        "attempt_count": attempt_count,
                    },
                    correlation_id=action.correlation_id,
                )
                session.commit()
            except SQLAlchemyError as exc:
                session.rollback()
                logger.error(
                    "Database error escalating exhausted verification: %s",
                    exc.__class__.__name__,
                    extra={"execution_id": str(execution.id)},
                )
                raise InternalServerError() from exc
            return VerificationResponse(
                execution_id=execution.id,
                action_id=action.id,
                outcome=VerificationOutcome.INDETERMINATE,
                execution_status=ExecutionState.SUCCEEDED,
                action_status=ActionState.ESCALATED,
                verified_at=None,
                discrepancies=[],
            )

        claim_token = uuid4().hex
        lease_expires_at = now + timedelta(
            seconds=settings.verification_timeout_seconds
            + settings.verification_lease_grace_seconds
        )
        attempt_number = attempt_count + 1
        command = VerificationCommand(
            execution_id=execution.id,
            action_id=action.id,
            action_type=action.action_type,
            agent_environment=action.agent.environment if action.agent is not None else "unknown",
            external_reference=execution.external_reference,
            expected_state=dict(expected.expected_state),
            idempotency_key=execution.idempotency_key,
            correlation_id=action.correlation_id,
            timeout_seconds=settings.verification_timeout_seconds,
        )
        allowed_fields = expected.allowed_fields
        correlation_id = action.correlation_id
        agent_id = action.agent_id

        try:
            self._audit_repo.append(
                session,
                event_type=_CLAIM_EVENT_TYPE,
                actor_type=AuditActorType.SYSTEM,
                actor_id=_VERIFICATION_ACTOR_ID,
                action_id=action.id,
                execution_id=execution.id,
                agent_id=agent_id,
                description="Outcome verification attempt claimed.",
                event_data={
                    "execution_id": str(execution.id),
                    "attempt_number": attempt_number,
                    "claim_token": claim_token,
                    "claimed_at": now.isoformat(),
                    "lease_expires_at": lease_expires_at.isoformat(),
                    "expected_fields": sorted(allowed_fields),
                },
                correlation_id=correlation_id,
            )
            session.commit()
        except SQLAlchemyError as exc:
            session.rollback()
            logger.error(
                "Database error claiming verification attempt: %s",
                exc.__class__.__name__,
                extra={"execution_id": str(execution_id)},
            )
            raise InternalServerError() from exc

        # ------------------------------------------------------------------
        # PHASE 2: Invoke adapter.verify() outside any DB transaction
        # ------------------------------------------------------------------
        try:
            raw_result = adapter.verify(command)
        except TimeoutError:
            raw_result = VerificationResult(
                outcome=VerificationOutcome.INDETERMINATE,
                error_type="TimeoutError",
            )
        except Exception as exc:  # noqa: BLE001 — fail safe to INDETERMINATE
            logger.warning(
                "Verification adapter raised unexpected error: %s",
                exc.__class__.__name__,
                extra={"execution_id": str(execution_id), "correlation_id": correlation_id},
            )
            raw_result = VerificationResult(
                outcome=VerificationOutcome.INDETERMINATE,
                error_type=_sanitize_error_type(exc.__class__.__name__),
            )

        outcome, checked_fields, discrepancies, error_type = validate_verification_result(
            raw_result,
            allowed_fields=allowed_fields,
        )

        # ------------------------------------------------------------------
        # PHASE 3: Re-lock, verify claim ownership, commit outcome + audit
        # ------------------------------------------------------------------
        done_at = utc_now()
        try:
            locked_action = self._repo.lock_action_by_id_for_update(session, action_id=action_id)
            if locked_action is None:
                session.rollback()
                raise InternalServerError()

            locked_exec = self._repo.lock_execution_for_update(
                session,
                execution_id=execution_id,
                action_id=locked_action.id,
            )
            if locked_exec is None:
                session.rollback()
                raise InternalServerError()

            current_claim = self._repo.get_latest_audit_event_by_type(
                session,
                execution_id=locked_exec.id,
                event_type=_CLAIM_EVENT_TYPE,
            )
            current_token = (
                (current_claim.event_data or {}).get("claim_token") if current_claim else None
            )
            if (
                locked_exec.verified_at is not None
                or locked_action.status != ActionState.COMPLETED.value
                or current_token != claim_token
            ):
                session.rollback()
                raise ConflictError(
                    "Verification claim is no longer current.",
                    code="STALE_VERIFICATION_CLAIM",
                )

            if outcome is VerificationOutcome.VERIFIED:
                locked_exec.verified_at = max(done_at, locked_exec.started_at or done_at)
                event_type = "execution.verified"
                desc = "Post-execution outcome verified successfully."
                event_data: dict[str, object] = {
                    "execution_id": str(locked_exec.id),
                    "claim_token": claim_token,
                    "attempt_number": attempt_number,
                    "checked_fields": list(checked_fields),
                    "verified_at": locked_exec.verified_at.isoformat(),
                }
            elif outcome is VerificationOutcome.DISCREPANCY:
                locked_action.status = ActionState.ESCALATED.value
                event_type = "execution.verification_discrepancy"
                desc = "Verification discrepancy detected; action escalated."
                event_data = {
                    "execution_id": str(locked_exec.id),
                    "claim_token": claim_token,
                    "attempt_number": attempt_number,
                    "checked_fields": list(checked_fields),
                    "discrepancies": [d.model_dump(mode="json") for d in discrepancies],
                }
            else:
                next_retry_at = done_at + timedelta(seconds=settings.verification_backoff_seconds)
                event_type = "execution.verification_indeterminate"
                desc = "Outcome verification was indeterminate."
                event_data = {
                    "execution_id": str(locked_exec.id),
                    "claim_token": claim_token,
                    "attempt_number": attempt_number,
                    "next_retry_at": next_retry_at.isoformat(),
                }
                if error_type is not None:
                    event_data["error_type"] = error_type

            self._repo.save_execution_and_action(
                session,
                execution=locked_exec,
                action=locked_action,
            )
            self._audit_repo.append(
                session,
                event_type=event_type,
                actor_type=AuditActorType.SYSTEM,
                actor_id=_VERIFICATION_ACTOR_ID,
                action_id=locked_action.id,
                execution_id=locked_exec.id,
                agent_id=agent_id,
                description=desc,
                event_data=event_data,
                correlation_id=correlation_id,
            )
            session.commit()
        except ConflictError:
            raise
        except SQLAlchemyError as exc:
            session.rollback()
            logger.error(
                "Database error finalizing verification: %s",
                exc.__class__.__name__,
                extra={"execution_id": str(execution_id), "correlation_id": correlation_id},
            )
            raise InternalServerError() from exc

        return VerificationResponse(
            execution_id=locked_exec.id,
            action_id=locked_action.id,
            outcome=outcome,
            execution_status=ExecutionState(locked_exec.status),
            action_status=ActionState(locked_action.status),
            verified_at=locked_exec.verified_at,
            discrepancies=list(discrepancies),
        )
