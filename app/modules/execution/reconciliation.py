"""Three-phase provider reconciliation service for UNKNOWN / stale RECONCILING executions.

Strict invariants:
- Never rewrites historical ``ExecutionAttempt`` rows (a stale UNKNOWN attempt stays UNKNOWN).
- Never authorizes retries or creates ``RecoveryDecision`` rows (deferred to Week 5).
- Enforces ``supports_outcome_lookup`` and ``supports_authoritative_absence`` capability gates.
- Downgrades unsupported ``ABSENT`` responses to ``INDETERMINATE``.
- Never populates ``Execution.verified_at`` (reconciliation != outcome verification).
- Never exposes ``claim_token`` or internal ``executions.idempotency_key``.
"""

from __future__ import annotations

import inspect
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.enums import (
    ActionState,
    AuditActorType,
    ExecutionState,
    RecoveryAction,
    RecoveryDecisionStatus,
)
from app.core.exceptions import (
    ConflictError,
    InternalServerError,
    RequestValidationError,
    ResourceNotFoundError,
)
from app.core.logging import get_logger
from app.db.base import utc_now
from app.modules.audit.repository import AuditRepository
from app.modules.execution.adapters import (
    DEFAULT_ADAPTER_REGISTRY,
    AdapterRegistry,
    ReconciliationOutcome,
)
from app.modules.execution.repository import ExecutionRepository
from app.modules.execution.schemas import ReconcileSweepResponse, ReconciliationResponse

logger = get_logger(__name__)

DEFAULT_RECONCILE_SWEEP_LIMIT = 100
MAX_RECONCILE_SWEEP_LIMIT = 500
_RECONCILE_ACTOR_ID = "reconciliation-service"
_CLAIM_EVENT_TYPE = "execution.reconciliation_attempted"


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


def _invoke_adapter_reconcile(
    adapter: object,
    *,
    idempotency_key: str,
    external_reference: str | None,
    timeout_seconds: float,
) -> ReconciliationOutcome:
    """Invoke ``adapter.reconcile`` passing ``timeout_seconds`` when supported."""
    reconcile_fn = adapter.reconcile  # type: ignore[attr-defined]
    try:
        params = inspect.signature(reconcile_fn).parameters
    except (TypeError, ValueError):
        return reconcile_fn(
            idempotency_key=idempotency_key,
            external_reference=external_reference,
        )
    if "timeout_seconds" in params or any(
        p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
    ):
        return reconcile_fn(
            idempotency_key=idempotency_key,
            external_reference=external_reference,
            timeout_seconds=timeout_seconds,
        )
    return reconcile_fn(
        idempotency_key=idempotency_key,
        external_reference=external_reference,
    )


class ReconciliationService:
    """Safely reconciles UNKNOWN and expired RECONCILING executions using persistent claims."""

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

    def _finalize_linked_retry_decision_locked(
        self,
        session: Session,
        *,
        action,
        execution,
        done_at: datetime,
        outcome: ReconciliationOutcome,
        escalated: bool = False,
        escalation_reason: str | None = None,
    ) -> None:
        """Close out a linked APPROVED RETRY RecoveryDecision atomically (canonical lock order).

        Caller MUST already hold row locks on ``ActionRequest`` and ``Execution``.
        Lock order preserved: ActionRequest -> Execution -> ExecutionAttempt -> RecoveryDecision.
        - SUCCEEDED / FAILED: mark linked APPROVED RETRY decision EXECUTED.
        - ESCALATED: cancel linked APPROVED RETRY decision with audited reason.
        - ABSENT (authoritative): cancel linked APPROVED RETRY decision with reason
          RECONCILE_ABSENT so the decision cannot be executed again and no longer blocks
          a fresh recovery decision (one-attempt-per-decision immutability).
        - INDETERMINATE: keep APPROVED unchanged (non-authoritative; do not fabricate
          terminal states).
        """
        if not escalated and outcome not in (
            ReconciliationOutcome.SUCCEEDED,
            ReconciliationOutcome.FAILED,
            ReconciliationOutcome.ABSENT,
        ):
            return

        attempts = self._repo.lock_attempts_for_update(session, execution_id=execution.id)
        if not attempts:
            return
        latest_attempt = attempts[-1]
        raw_metadata = latest_attempt.request_metadata
        if not isinstance(raw_metadata, dict):
            return
        raw_decision_id = raw_metadata.get("recovery_decision_id")
        if not isinstance(raw_decision_id, str) or not raw_decision_id:
            return
        try:
            linked_decision_id = UUID(raw_decision_id)
        except ValueError:
            return

        decision = self._repo.lock_recovery_decision_for_update(
            session,
            decision_id=linked_decision_id,
            execution_id=execution.id,
        )
        if decision is None:
            return
        # Only finalize APPROVED RETRY decisions linked to the latest recovery attempt.
        if (
            decision.status != RecoveryDecisionStatus.APPROVED.value
            or decision.recovery_action != RecoveryAction.RETRY.value
        ):
            return

        ts = max(done_at, decision.created_at)
        previous_status = decision.status
        if escalated:
            reason_code = escalation_reason or "RECONCILIATION_ESCALATED"
            decision.status = RecoveryDecisionStatus.CANCELLED.value
            decision.decided_by = _RECONCILE_ACTOR_ID
            decision.decided_at = ts
            decision.updated_at = ts
            event_type = "recovery.decision_cancelled"
            description = "Linked RETRY decision cancelled after reconciliation escalated."
        elif outcome is ReconciliationOutcome.ABSENT:
            reason_code = "RECONCILE_ABSENT"
            decision.status = RecoveryDecisionStatus.CANCELLED.value
            decision.decided_by = _RECONCILE_ACTOR_ID
            decision.decided_at = ts
            decision.updated_at = ts
            event_type = "recovery.decision_cancelled"
            description = (
                "Linked RETRY decision cancelled after authoritative ABSENT reconciliation."
            )
        else:
            reason_code = (
                "RECONCILE_SUCCEEDED"
                if outcome is ReconciliationOutcome.SUCCEEDED
                else "RECONCILE_FAILED"
            )
            decision.status = RecoveryDecisionStatus.EXECUTED.value
            decision.updated_at = ts
            event_type = "recovery.decision_executed"
            description = (
                "Linked RETRY decision marked EXECUTED after reconciliation completed "
                f"({outcome.value})."
            )

        self._repo.save_recovery_decision(session, decision=decision)
        self._audit_repo.append(
            session,
            event_type=event_type,
            actor_type=AuditActorType.SYSTEM,
            actor_id=_RECONCILE_ACTOR_ID,
            action_id=action.id,
            execution_id=execution.id,
            agent_id=action.agent_id,
            description=description,
            event_data={
                "decision_id": str(decision.id),
                "execution_id": str(execution.id),
                "action_id": str(action.id),
                "recovery_action": decision.recovery_action,
                "previous_status": previous_status,
                "new_status": decision.status,
                "reason_codes": [reason_code],
                "attempt_number": latest_attempt.attempt_number,
                "reconciliation_outcome": outcome.value,
            },
            correlation_id=action.correlation_id,
        )

    def _escalate_locked(
        self,
        session: Session,
        *,
        action,
        execution,
        reason: str,
        claim_token: str | None = None,
    ) -> ReconciliationResponse:
        done_at = utc_now()
        execution.status = ExecutionState.ESCALATED.value
        execution.completed_at = None
        action.status = ActionState.ESCALATED.value
        event_data: dict[str, object] = {
            "execution_id": str(execution.id),
            "reason_code": reason,
        }
        if claim_token is not None:
            event_data["claim_token"] = claim_token
        self._repo.save_execution_and_action(session, execution=execution, action=action)
        self._audit_repo.append(
            session,
            event_type="execution.escalated",
            actor_type=AuditActorType.SYSTEM,
            actor_id=_RECONCILE_ACTOR_ID,
            action_id=action.id,
            execution_id=execution.id,
            agent_id=action.agent_id,
            description="Execution escalated during reconciliation.",
            event_data=event_data,
            correlation_id=action.correlation_id,
        )
        self._finalize_linked_retry_decision_locked(
            session,
            action=action,
            execution=execution,
            done_at=done_at,
            outcome=ReconciliationOutcome.INDETERMINATE,
            escalated=True,
            escalation_reason=reason,
        )
        session.commit()
        return ReconciliationResponse(
            execution_id=execution.id,
            action_id=action.id,
            outcome=ReconciliationOutcome.INDETERMINATE,
            execution_status=ExecutionState.ESCALATED,
            action_status=ActionState.ESCALATED,
        )

    def reconcile_execution(
        self,
        session: Session,
        *,
        execution_id: UUID,
    ) -> ReconciliationResponse:
        """Run one lease-protected reconciliation cycle for an UNKNOWN/stale-RECONCILING row."""
        settings = self._get_settings()

        # ------------------------------------------------------------------
        # PHASE 1: Lock, validate eligibility/capability/backoff/attempts, claim
        # ------------------------------------------------------------------
        action_id = self._repo.get_execution_action_id(session, execution_id=execution_id)
        if action_id is None:
            raise ResourceNotFoundError("Execution was not found.", code="EXECUTION_NOT_FOUND")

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

        now = utc_now()
        if execution.status not in (
            ExecutionState.UNKNOWN.value,
            ExecutionState.RECONCILING.value,
        ):
            raise ConflictError(
                "Execution is not eligible for reconciliation.",
                code="EXECUTION_NOT_RECONCILABLE",
            )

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

        locked_attempts = self._repo.lock_attempts_for_update(session, execution_id=execution.id)
        latest_exec_attempt = locked_attempts[-1] if locked_attempts else None
        reconciled_attempt_id = str(latest_exec_attempt.id) if latest_exec_attempt else None
        reconciled_attempt_number = (
            latest_exec_attempt.attempt_number if latest_exec_attempt else None
        )

        if execution.status == ExecutionState.RECONCILING.value:
            lease_exp = (
                _parse_iso_utc((latest_claim.event_data or {}).get("lease_expires_at"))
                if latest_claim is not None
                else None
            )
            if lease_exp is None:
                # Defensive fallback using Execution.updated_at.
                stale_window = timedelta(
                    seconds=settings.reconciliation_timeout_seconds
                    + settings.stale_reconciliation_grace_seconds
                )
                lease_exp = execution.updated_at + stale_window
            if lease_exp > now:
                raise ConflictError(
                    "Reconciliation is already in progress for this execution.",
                    code="RECONCILIATION_ALREADY_IN_PROGRESS",
                )
        else:
            latest_backoff_event = self._repo.get_latest_audit_event_by_types(
                session,
                execution_id=execution.id,
                event_types=(
                    "execution.reconciliation_indeterminate",
                    "execution.reconciliation_absent",
                ),
            )
            if latest_backoff_event is not None:
                ev_data = latest_backoff_event.event_data or {}
                ev_attempt_id = ev_data.get("reconciled_attempt_id")
                # Scope backoff to the same attempt so a newer attempt can reconcile immediately.
                same_attempt = (
                    ev_attempt_id is None
                    or reconciled_attempt_id is None
                    or ev_attempt_id == reconciled_attempt_id
                )
                if same_attempt:
                    next_retry_at = _parse_iso_utc(ev_data.get("next_retry_at"))
                    if next_retry_at is not None and now < next_retry_at:
                        raise ConflictError(
                            "Reconciliation backoff window is still active.",
                            code="RECONCILIATION_BACKOFF_ACTIVE",
                        )

        adapter = self._registry.get(action.action_type)
        if adapter is None or not adapter.capabilities.supports_outcome_lookup:
            try:
                return self._escalate_locked(
                    session,
                    action=action,
                    execution=execution,
                    reason="RECONCILIATION_UNSUPPORTED",
                )
            except SQLAlchemyError as exc:
                session.rollback()
                logger.error(
                    "Database error escalating unsupported reconciliation: %s",
                    exc.__class__.__name__,
                    extra={"execution_id": str(execution_id)},
                )
                raise InternalServerError() from exc

        if attempt_count >= settings.reconciliation_max_attempts:
            try:
                return self._escalate_locked(
                    session,
                    action=action,
                    execution=execution,
                    reason="MAX_RECONCILIATION_ATTEMPTS_EXCEEDED",
                )
            except SQLAlchemyError as exc:
                session.rollback()
                logger.error(
                    "Database error escalating exhausted reconciliation: %s",
                    exc.__class__.__name__,
                    extra={"execution_id": str(execution_id)},
                )
                raise InternalServerError() from exc

        claim_token = uuid4().hex
        attempt_number = attempt_count + 1
        attempt_binding: dict[str, object] = {}
        if reconciled_attempt_id is not None and reconciled_attempt_number is not None:
            attempt_binding = {
                "reconciled_attempt_id": reconciled_attempt_id,
                "reconciled_attempt_number": reconciled_attempt_number,
            }
        lease_expires_at = now + timedelta(
            seconds=settings.reconciliation_timeout_seconds
            + settings.stale_reconciliation_grace_seconds
        )
        internal_idem_key = execution.idempotency_key
        external_reference = execution.external_reference
        correlation_id = action.correlation_id
        agent_id = action.agent_id
        caps = adapter.capabilities

        try:
            execution.status = ExecutionState.RECONCILING.value
            execution.completed_at = None
            self._repo.save_execution_and_action(session, execution=execution, action=action)
            self._audit_repo.append(
                session,
                event_type=_CLAIM_EVENT_TYPE,
                actor_type=AuditActorType.SYSTEM,
                actor_id=_RECONCILE_ACTOR_ID,
                action_id=action.id,
                execution_id=execution.id,
                agent_id=agent_id,
                description="Provider reconciliation attempt claimed.",
                event_data={
                    "execution_id": str(execution.id),
                    "attempt_number": attempt_number,
                    "claim_token": claim_token,
                    "claimed_at": now.isoformat(),
                    "lease_expires_at": lease_expires_at.isoformat(),
                    **attempt_binding,
                },
                correlation_id=correlation_id,
            )
            session.commit()
        except SQLAlchemyError as exc:
            session.rollback()
            logger.error(
                "Database error claiming reconciliation: %s",
                exc.__class__.__name__,
                extra={"execution_id": str(execution_id)},
            )
            raise InternalServerError() from exc

        # ------------------------------------------------------------------
        # PHASE 2: Invoke adapter.reconcile() outside any DB transaction.
        # Note: reconcile/verify still execute in-process with adapter HTTP timeouts;
        # full subprocess isolation for reconcile/verify is deferred past Phase 3A.
        # ------------------------------------------------------------------
        try:
            raw_outcome = _invoke_adapter_reconcile(
                adapter,
                idempotency_key=internal_idem_key,
                external_reference=external_reference,
                timeout_seconds=float(settings.reconciliation_timeout_seconds),
            )
        except Exception as exc:  # noqa: BLE001 — fail closed to INDETERMINATE
            logger.warning(
                "Reconciliation adapter raised error: %s",
                exc.__class__.__name__,
                extra={"execution_id": str(execution_id), "correlation_id": correlation_id},
            )
            raw_outcome = ReconciliationOutcome.INDETERMINATE

        if not isinstance(raw_outcome, ReconciliationOutcome):
            outcome = ReconciliationOutcome.INDETERMINATE
        elif (
            raw_outcome is ReconciliationOutcome.ABSENT and not caps.supports_authoritative_absence
        ):
            # Eventual-consistency NOT_FOUND must never count as proof of non-execution.
            outcome = ReconciliationOutcome.INDETERMINATE
        else:
            outcome = raw_outcome

        # ------------------------------------------------------------------
        # PHASE 3: Re-lock, verify claim token (zombie protection), finalize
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
                locked_exec.status != ExecutionState.RECONCILING.value
                or current_token != claim_token
            ):
                session.rollback()
                raise ConflictError(
                    "Reconciliation claim is no longer current.",
                    code="STALE_RECONCILIATION_CLAIM",
                )

            locked_attempts_p3 = self._repo.lock_attempts_for_update(
                session, execution_id=locked_exec.id
            )
            current_latest_attempt_id = (
                str(locked_attempts_p3[-1].id) if locked_attempts_p3 else None
            )
            if current_latest_attempt_id != reconciled_attempt_id:
                session.rollback()
                raise ConflictError(
                    "A newer execution attempt started during reconciliation.",
                    code="STALE_RECONCILIATION_CLAIM",
                )

            if outcome is ReconciliationOutcome.SUCCEEDED:
                locked_exec.status = ExecutionState.SUCCEEDED.value
                locked_exec.completed_at = max(done_at, locked_exec.started_at or done_at)
                # Reconciliation does NOT populate verified_at (verification is separate).
                locked_exec.verified_at = None
                locked_action.status = ActionState.COMPLETED.value
                event_type = "execution.reconciled_succeeded"
                desc = "Reconciliation confirmed execution succeeded at provider."
                event_data: dict[str, object] = {
                    "execution_id": str(locked_exec.id),
                    "claim_token": claim_token,
                    "attempt_number": attempt_number,
                    **attempt_binding,
                }
            elif outcome is ReconciliationOutcome.FAILED:
                locked_exec.status = ExecutionState.FAILED.value
                locked_exec.completed_at = max(done_at, locked_exec.started_at or done_at)
                locked_exec.verified_at = None
                locked_action.status = ActionState.FAILED.value
                event_type = "execution.reconciled_failed"
                desc = "Reconciliation confirmed execution failed without side effects."
                event_data = {
                    "execution_id": str(locked_exec.id),
                    "claim_token": claim_token,
                    "attempt_number": attempt_number,
                    **attempt_binding,
                }
            elif outcome is ReconciliationOutcome.ABSENT:
                # Step 4C records authoritative absence for Week 5 Recovery Engine only.
                # It MUST NOT inspect supports_retry_after_absent, retry, or escalate here.
                # Phase 3A (M-10.4): enforce reconciliation backoff before repeating ABSENT lookups.
                next_retry_at = done_at + timedelta(seconds=settings.reconciliation_backoff_seconds)
                locked_exec.status = ExecutionState.UNKNOWN.value
                locked_exec.completed_at = None
                locked_action.status = ActionState.EXECUTING.value
                event_type = "execution.reconciliation_absent"
                desc = "Reconciliation confirmed provider never received execution."
                event_data = {
                    "execution_id": str(locked_exec.id),
                    "claim_token": claim_token,
                    "attempt_number": attempt_number,
                    "next_retry_at": next_retry_at.isoformat(),
                    **attempt_binding,
                }
            else:
                if attempt_number >= settings.reconciliation_max_attempts:
                    locked_exec.status = ExecutionState.ESCALATED.value
                    locked_exec.completed_at = None
                    locked_action.status = ActionState.ESCALATED.value
                    event_type = "execution.escalated"
                    desc = "Max reconciliation attempts reached; execution escalated."
                    event_data = {
                        "execution_id": str(locked_exec.id),
                        "claim_token": claim_token,
                        "attempt_number": attempt_number,
                        "reason_code": "MAX_RECONCILIATION_ATTEMPTS_EXCEEDED",
                        **attempt_binding,
                    }
                else:
                    next_retry_at = done_at + timedelta(
                        seconds=settings.reconciliation_backoff_seconds
                    )
                    locked_exec.status = ExecutionState.UNKNOWN.value
                    locked_exec.completed_at = None
                    event_type = "execution.reconciliation_indeterminate"
                    desc = "Reconciliation outcome was indeterminate."
                    event_data = {
                        "execution_id": str(locked_exec.id),
                        "claim_token": claim_token,
                        "attempt_number": attempt_number,
                        "next_retry_at": next_retry_at.isoformat(),
                        **attempt_binding,
                    }

            self._repo.save_execution_and_action(
                session,
                execution=locked_exec,
                action=locked_action,
            )
            self._audit_repo.append(
                session,
                event_type=event_type,
                actor_type=AuditActorType.SYSTEM,
                actor_id=_RECONCILE_ACTOR_ID,
                action_id=locked_action.id,
                execution_id=locked_exec.id,
                agent_id=agent_id,
                description=desc,
                event_data=event_data,
                correlation_id=correlation_id,
            )
            self._finalize_linked_retry_decision_locked(
                session,
                action=locked_action,
                execution=locked_exec,
                done_at=done_at,
                outcome=outcome,
                escalated=(locked_exec.status == ExecutionState.ESCALATED.value),
                escalation_reason=(
                    "MAX_RECONCILIATION_ATTEMPTS_EXCEEDED"
                    if locked_exec.status == ExecutionState.ESCALATED.value
                    else None
                ),
            )
            session.commit()
        except ConflictError:
            raise
        except SQLAlchemyError as exc:
            session.rollback()
            logger.error(
                "Database error finalizing reconciliation: %s",
                exc.__class__.__name__,
                extra={"execution_id": str(execution_id), "correlation_id": correlation_id},
            )
            raise InternalServerError() from exc

        return ReconciliationResponse(
            execution_id=locked_exec.id,
            action_id=locked_action.id,
            outcome=outcome,
            execution_status=ExecutionState(locked_exec.status),
            action_status=ActionState(locked_action.status),
        )

    def reconcile_unknown(
        self,
        session: Session,
        *,
        limit: int = DEFAULT_RECONCILE_SWEEP_LIMIT,
    ) -> ReconcileSweepResponse:
        """Run bounded reconciliation over eligible UNKNOWN and stale RECONCILING executions."""
        if isinstance(limit, bool) or not (1 <= limit <= MAX_RECONCILE_SWEEP_LIMIT):
            raise RequestValidationError(
                f"limit must be between 1 and {MAX_RECONCILE_SWEEP_LIMIT}.",
                code="VALIDATION_ERROR",
            )

        settings = self._get_settings()
        stale_window = timedelta(
            seconds=settings.reconciliation_timeout_seconds
            + settings.stale_reconciliation_grace_seconds
        )
        now = utc_now()
        candidates = self._repo.list_reconcilable_executions(
            session,
            stale_reconciling_cutoff=now - stale_window,
            limit=limit,
        )
        results: list[ReconciliationResponse] = []

        for _action_id, exec_id in candidates:
            try:
                resp = self.reconcile_execution(session, execution_id=exec_id)
                results.append(resp)
            except ConflictError:
                session.rollback()
                continue
            except InternalServerError:
                continue

        return ReconcileSweepResponse(
            processed_count=len(results),
            results=results,
        )
