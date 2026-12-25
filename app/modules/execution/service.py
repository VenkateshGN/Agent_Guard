"""Three-phase Execution Controller service with strict transactional isolation.

Phase 1 (short DB TX): lock ActionRequest -> verify approval & adapter -> persist Execution
  (EXECUTING) + Attempt #1 (STARTED) + ActionRequest (EXECUTING) + AuditEvent -> COMMIT.
Phase 2 (no DB TX / no locks): invoke registered ExecutionAdapter with internal idempotency key.
Phase 3 (new short DB TX): lock ActionRequest -> Execution -> Attempt -> finalize outcome
  atomically with AuditEvent -> COMMIT.

Strict invariants:
- Never exposes ``executions.idempotency_key`` in responses, logs, metadata, or audit events.
- Never sets ``Execution.verified_at`` (reserved for post-execution Outcome Verification).
- Never blindly retries TIMEOUT/UNKNOWN outcomes or lets ``retryable=True`` authorize retries.
"""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID, uuid4

from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.enums import (
    ActionState,
    ApprovalStatus,
    AuditActorType,
    ExecutionAttemptStatus,
    ExecutionState,
)
from app.core.exceptions import (
    ConflictError,
    InternalServerError,
    RequestValidationError,
    ResourceNotFoundError,
)
from app.core.logging import get_logger
from app.db.base import utc_now
from app.db.models import Agent, Execution, ExecutionAttempt
from app.modules.audit.repository import AuditRepository
from app.modules.execution.adapters import (
    DEFAULT_ADAPTER_REGISTRY,
    AdapterOutcome,
    AdapterRegistry,
    AdapterResult,
    ExecutionCommand,
)
from app.modules.execution.adapters.registry import build_adapter_env
from app.modules.execution.isolation.runner import SubprocessExecutionRunner
from app.modules.execution.outcomes import map_adapter_result, unknown_result_for_exception
from app.modules.execution.repository import ExecutionRepository
from app.modules.execution.schemas import (
    ExecutionAttemptListResponse,
    ExecutionAttemptResponse,
    ExecutionListResponse,
    ExecutionResponse,
)

logger = get_logger(__name__)

DEFAULT_EXECUTION_LIST_LIMIT = 50
MAX_EXECUTION_LIST_LIMIT = 100
_CONTROLLER_ACTOR_ID = "execution-controller"


@dataclass(frozen=True, slots=True)
class ExecuteOutcome:
    """Wrapper returned by ExecutionService.execute_action()."""

    response: ExecutionResponse
    is_replay: bool


def _generate_execution_idempotency_key() -> str:
    """Generate an AgentGuard-owned globally unique outbound idempotency key."""
    return f"ag_exec_{uuid4().hex}"


def _build_execution_response(
    execution: Execution,
    *,
    correlation_id: str,
    is_replay: bool = False,
) -> ExecutionResponse:
    return ExecutionResponse(
        id=execution.id,
        action_id=execution.action_id,
        status=ExecutionState(execution.status),
        external_reference=execution.external_reference,
        started_at=execution.started_at,
        completed_at=execution.completed_at,
        verified_at=execution.verified_at,
        result=dict(execution.result or {}),
        error=dict(execution.error or {}),
        correlation_id=correlation_id,
        idempotent_replay=is_replay,
        created_at=execution.created_at,
        updated_at=execution.updated_at,
    )


def _build_error_payload(result: AdapterResult) -> dict[str, str]:
    payload: dict[str, str] = {"outcome": result.outcome.value}
    if result.error_type:
        payload["error_type"] = result.error_type
    if result.error_message:
        payload["error_message"] = result.error_message
    return payload


def _is_execution_unique_conflict(exc: IntegrityError) -> bool:
    orig = str(exc.orig)
    diag = getattr(exc.orig, "diag", None)
    constraint = getattr(diag, "constraint_name", None)
    if constraint is not None:
        return "action_id" in constraint and "executions" in constraint
    return "uq_executions_action_id" in orig or "action_id" in orig


class ExecutionService:
    """Coordinates safe, idempotent, 3-phase execution of approved AI-agent actions."""

    def __init__(
        self,
        *,
        execution_repo: ExecutionRepository | None = None,
        audit_repo: AuditRepository | None = None,
        adapter_registry: AdapterRegistry | None = None,
        settings: Settings | None = None,
        isolation_runner: SubprocessExecutionRunner | None = None,
    ) -> None:
        self._repo = execution_repo or ExecutionRepository()
        self._audit_repo = audit_repo or AuditRepository()
        self._registry = adapter_registry or DEFAULT_ADAPTER_REGISTRY
        self._settings = settings
        self._isolation_runner = isolation_runner

    def _get_settings(self) -> Settings:
        return self._settings if self._settings is not None else get_settings()

    def execute_action(
        self,
        session: Session,
        *,
        agent: Agent,
        action_id: UUID,
    ) -> ExecuteOutcome:
        """Execute an APPROVED action owned by ``agent``, or replay its existing Execution."""
        settings = self._get_settings()

        # ------------------------------------------------------------------
        # PHASE 1: Short DB transaction (prepare, persist, commit BEFORE I/O)
        # ------------------------------------------------------------------
        action = self._repo.lock_action_for_update(
            session,
            action_id=action_id,
            agent_id=agent.id,
        )
        if action is None:
            raise ResourceNotFoundError("Requested action was not found.")

        existing = self._repo.get_execution_by_action_for_agent(
            session,
            action_id=action.id,
            agent_id=agent.id,
        )
        if existing is not None:
            return ExecuteOutcome(
                response=_build_execution_response(
                    existing,
                    correlation_id=action.correlation_id,
                    is_replay=True,
                ),
                is_replay=True,
            )

        if action.status != ActionState.APPROVED.value:
            raise ConflictError(
                "Action is not approved for execution.",
                code="ACTION_NOT_APPROVED",
            )

        # Defense-in-depth: if approval rows exist, ensure the latest approval is APPROVED.
        latest_approval = self._repo.lock_latest_approval_for_update(
            session,
            action_id=action.id,
        )
        if latest_approval is not None and latest_approval.status != ApprovalStatus.APPROVED.value:
            raise ConflictError(
                "Action approval is not in APPROVED state.",
                code="ACTION_NOT_APPROVED",
            )

        adapter = self._registry.get(action.action_type)
        if adapter is None:
            raise RequestValidationError(
                "No execution adapter is registered for this action type.",
                code="UNSUPPORTED_ACTION_TYPE",
            )

        now = utc_now()
        execution_id = uuid4()
        attempt_id = uuid4()
        internal_idem_key = _generate_execution_idempotency_key()

        execution = Execution(
            id=execution_id,
            action_id=action.id,
            status=ExecutionState.EXECUTING.value,
            idempotency_key=internal_idem_key,
            started_at=now,
            completed_at=None,
            verified_at=None,
            result={},
            error={},
        )
        attempt = ExecutionAttempt(
            id=attempt_id,
            execution_id=execution_id,
            attempt_number=1,
            status=ExecutionAttemptStatus.STARTED.value,
            started_at=now,
            completed_at=None,
            request_metadata={
                "adapter": adapter.name,
                "action_type": action.action_type,
                "attempt_number": 1,
            },
            response_metadata={},
        )
        action.status = ActionState.EXECUTING.value

        # Snapshot plain values for Phase 2 before commit expires ORM attributes.
        # Timeout always comes from trusted application config, never untrusted action payload.
        trusted_timeout = settings.resolve_execution_timeout(adapter.name)
        command = ExecutionCommand(
            execution_id=execution_id,
            attempt_id=attempt_id,
            attempt_number=1,
            action_id=action.id,
            agent_id=agent.id,
            agent_environment=agent.environment,
            action_type=action.action_type,
            payload=dict(action.requested_payload or {}),
            context=dict(action.context or {}),
            idempotency_key=internal_idem_key,
            correlation_id=action.correlation_id,
            timeout_seconds=trusted_timeout,
        )
        correlation_id = action.correlation_id
        attempt_started_at = now

        try:
            self._repo.add_execution_and_attempt(
                session,
                execution=execution,
                attempt=attempt,
                action=action,
            )
            self._audit_repo.append(
                session,
                event_type="execution.started",
                actor_type=AuditActorType.SYSTEM,
                actor_id=_CONTROLLER_ACTOR_ID,
                action_id=action.id,
                execution_id=execution_id,
                agent_id=agent.id,
                description="Action execution started.",
                event_data={
                    "execution_id": str(execution_id),
                    "attempt_id": str(attempt_id),
                    "attempt_number": 1,
                    "adapter": adapter.name,
                    "previous_action_state": ActionState.APPROVED.value,
                    "new_action_state": ActionState.EXECUTING.value,
                    "execution_status": ExecutionState.EXECUTING.value,
                },
                correlation_id=correlation_id,
            )
            session.commit()
        except IntegrityError as exc:
            session.rollback()
            if _is_execution_unique_conflict(exc):
                replayed = self._repo.get_execution_by_action_for_agent(
                    session,
                    action_id=action_id,
                    agent_id=agent.id,
                )
                if replayed is not None:
                    return ExecuteOutcome(
                        response=_build_execution_response(
                            replayed,
                            correlation_id=correlation_id,
                            is_replay=True,
                        ),
                        is_replay=True,
                    )
            logger.error(
                "Integrity error preparing execution",
                extra={"agent_id": str(agent.id), "action_id": str(action_id)},
            )
            raise InternalServerError() from exc
        except SQLAlchemyError as exc:
            session.rollback()
            logger.error(
                "Database error preparing execution: %s",
                exc.__class__.__name__,
                extra={"agent_id": str(agent.id), "action_id": str(action_id)},
            )
            raise InternalServerError() from exc

        # ------------------------------------------------------------------
        # PHASE 2: External adapter call (ZERO database transactions / locks)
        # ------------------------------------------------------------------
        use_isolation = self._isolation_runner is not None or (
            settings.execution_isolation_enabled
            and not getattr(adapter, "is_in_process_mock", False)
        )
        try:
            if use_isolation:
                runner = self._isolation_runner or SubprocessExecutionRunner(
                    grace_terminate_seconds=settings.execution_grace_terminate_seconds,
                    max_request_bytes=settings.execution_ipc_max_request_bytes,
                    max_response_bytes=settings.execution_ipc_max_response_bytes,
                )
                adapter_result = runner.run(
                    adapter_name=adapter.name,
                    command=command,
                    deadline_seconds=trusted_timeout,
                    adapter_env=build_adapter_env(adapter.name, settings),
                ).result
            else:
                adapter_result = adapter.execute(command)
        except TimeoutError:
            adapter_result = AdapterResult(
                outcome=AdapterOutcome.TIMEOUT,
                error_type="TimeoutError",
                error_message="Execution adapter timed out; outcome is UNKNOWN.",
            )
        except Exception as exc:  # noqa: BLE001 — fail safe to UNKNOWN for any adapter error
            logger.warning(
                "Execution adapter raised unexpected error: %s",
                exc.__class__.__name__,
                extra={
                    "execution_id": str(execution_id),
                    "attempt_id": str(attempt_id),
                    "correlation_id": correlation_id,
                },
            )
            adapter_result = unknown_result_for_exception(exc)

        if not isinstance(adapter_result, AdapterResult) or not isinstance(
            adapter_result.outcome, AdapterOutcome
        ):
            adapter_result = AdapterResult(
                outcome=AdapterOutcome.UNKNOWN,
                error_type="MalformedAdapterResult",
                error_message="Execution adapter returned a malformed result.",
            )

        # ------------------------------------------------------------------
        # PHASE 3: New short DB transaction (finalize outcome + audit)
        # ------------------------------------------------------------------
        mapped = map_adapter_result(adapter_result)
        done_at = max(utc_now(), attempt_started_at)

        try:
            locked_action = self._repo.lock_action_for_update(
                session,
                action_id=action_id,
                agent_id=agent.id,
            )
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

            locked_attempt = self._repo.lock_attempt_for_update(
                session,
                attempt_id=attempt_id,
                execution_id=locked_exec.id,
            )
            if locked_attempt is None:
                session.rollback()
                raise InternalServerError()

            # Guard against concurrent reconciliation/finalization modifying this attempt first.
            if locked_attempt.status != ExecutionAttemptStatus.STARTED.value:
                session.rollback()
                replayed = self._repo.get_execution_by_action_for_agent(
                    session,
                    action_id=action_id,
                    agent_id=agent.id,
                )
                if replayed is not None:
                    return ExecuteOutcome(
                        response=_build_execution_response(
                            replayed,
                            correlation_id=correlation_id,
                            is_replay=True,
                        ),
                        is_replay=True,
                    )
                raise InternalServerError()

            previous_exec_status = locked_exec.status
            previous_action_state = locked_action.status

            locked_attempt.status = mapped.attempt_status.value
            locked_attempt.completed_at = done_at
            locked_attempt.response_metadata = dict(adapter_result.response_metadata or {})
            locked_attempt.external_reference = adapter_result.external_reference
            locked_attempt.error_type = adapter_result.error_type
            locked_attempt.error_message = adapter_result.error_message

            locked_exec.status = mapped.execution_status.value
            if adapter_result.external_reference is not None:
                locked_exec.external_reference = adapter_result.external_reference
            locked_exec.completed_at = done_at if mapped.set_execution_completed_at else None
            # Step 4B never populates verified_at; post-execution verification is deferred.
            locked_exec.verified_at = None

            if adapter_result.outcome is AdapterOutcome.SUCCEEDED:
                locked_exec.result = dict(adapter_result.result_summary or {})
                locked_exec.error = {}
            else:
                locked_exec.error = _build_error_payload(adapter_result)

            locked_action.status = mapped.action_status.value

            self._repo.save_finalization(
                session,
                execution=locked_exec,
                attempt=locked_attempt,
                action=locked_action,
            )
            audit_data: dict[str, str | int | None] = {
                "execution_id": str(locked_exec.id),
                "attempt_id": str(locked_attempt.id),
                "attempt_number": locked_attempt.attempt_number,
                "previous_execution_status": previous_exec_status,
                "new_execution_status": locked_exec.status,
                "attempt_status": locked_attempt.status,
                "previous_action_state": previous_action_state,
                "new_action_state": locked_action.status,
            }
            if locked_exec.external_reference is not None:
                audit_data["external_reference"] = locked_exec.external_reference
            if adapter_result.error_type is not None:
                audit_data["error_type"] = adapter_result.error_type

            self._audit_repo.append(
                session,
                event_type=mapped.audit_event_type,
                actor_type=AuditActorType.SYSTEM,
                actor_id=_CONTROLLER_ACTOR_ID,
                action_id=locked_action.id,
                execution_id=locked_exec.id,
                agent_id=agent.id,
                description=mapped.description,
                event_data=audit_data,
                correlation_id=correlation_id,
            )
            session.commit()
        except InternalServerError:
            raise
        except SQLAlchemyError as exc:
            session.rollback()
            logger.error(
                "Database error finalizing execution: %s",
                exc.__class__.__name__,
                extra={
                    "execution_id": str(execution_id),
                    "action_id": str(action_id),
                    "correlation_id": correlation_id,
                },
            )
            raise InternalServerError() from exc

        logger.info(
            "Execution finalized",
            extra={
                "execution_id": str(execution_id),
                "action_id": str(action_id),
                "execution_status": locked_exec.status,
                "attempt_status": locked_attempt.status,
                "correlation_id": correlation_id,
            },
        )
        return ExecuteOutcome(
            response=_build_execution_response(
                locked_exec,
                correlation_id=correlation_id,
                is_replay=False,
            ),
            is_replay=False,
        )

    def get_execution(
        self,
        session: Session,
        *,
        agent: Agent,
        action_id: UUID,
    ) -> ExecutionResponse:
        """Return the logical Execution for an owning agent's action (404 otherwise)."""
        action = self._repo.get_action_for_agent(session, action_id=action_id, agent_id=agent.id)
        if action is None:
            raise ResourceNotFoundError("Requested action was not found.")
        execution = self._repo.get_execution_by_action_for_agent(
            session,
            action_id=action_id,
            agent_id=agent.id,
        )
        if execution is None:
            raise ResourceNotFoundError(
                "Execution was not found for this action.",
                code="EXECUTION_NOT_FOUND",
            )
        return _build_execution_response(execution, correlation_id=action.correlation_id)

    def list_attempts(
        self,
        session: Session,
        *,
        agent: Agent,
        action_id: UUID,
    ) -> ExecutionAttemptListResponse:
        """Return immutable ExecutionAttempts for an owning agent's action (404 otherwise)."""
        action = self._repo.get_action_for_agent(session, action_id=action_id, agent_id=agent.id)
        if action is None:
            raise ResourceNotFoundError("Requested action was not found.")
        execution = self._repo.get_execution_by_action_for_agent(
            session,
            action_id=action_id,
            agent_id=agent.id,
        )
        if execution is None:
            raise ResourceNotFoundError(
                "Execution was not found for this action.",
                code="EXECUTION_NOT_FOUND",
            )
        attempts = self._repo.list_attempts_for_execution(session, execution_id=execution.id)
        return ExecutionAttemptListResponse(
            action_id=action.id,
            execution_id=execution.id,
            items=[ExecutionAttemptResponse.model_validate(item) for item in attempts],
        )

    def list_executions(
        self,
        session: Session,
        *,
        agent: Agent,
        limit: int = DEFAULT_EXECUTION_LIST_LIMIT,
        offset: int = 0,
    ) -> ExecutionListResponse:
        """Return paginated logical Executions owned by the authenticated agent."""
        if isinstance(limit, bool) or not (1 <= limit <= MAX_EXECUTION_LIST_LIMIT):
            raise RequestValidationError(
                f"limit must be between 1 and {MAX_EXECUTION_LIST_LIMIT}.",
                code="VALIDATION_ERROR",
            )
        if isinstance(offset, bool) or offset < 0:
            raise RequestValidationError(
                "offset must be greater than or equal to 0.",
                code="VALIDATION_ERROR",
            )
        rows, total = self._repo.list_executions_for_agent(
            session,
            agent_id=agent.id,
            limit=limit,
            offset=offset,
        )
        return ExecutionListResponse(
            items=[
                _build_execution_response(exec_row, correlation_id=corr_id)
                for exec_row, corr_id in rows
            ],
            total=total,
            limit=limit,
            offset=offset,
        )
