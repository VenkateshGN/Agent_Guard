"""Read-only orchestration service for Week 5 Step 5C Failure Diagnosis Engine.

Invariants:
- Strictly read-only: NEVER writes, flushes, commits, or emits audit events.
- Agent-scoped calls enforce ``ActionRequest.agent_id == agent.id`` and raise 404 otherwise.
- Never exposes internal provider idempotency keys, raw payloads, or exception text.
- Repeated calls are deterministic and idempotent with zero side effects.
"""

from __future__ import annotations

from uuid import UUID

from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.exceptions import ResourceNotFoundError
from app.db.base import utc_now
from app.db.models.action_request import ActionRequest
from app.db.models.agent import Agent
from app.db.models.execution import Execution
from app.modules.diagnosis.analyzer import FailureCauseAnalyzer
from app.modules.diagnosis.classifier import FailureClassifier
from app.modules.diagnosis.evidence import FailureEvidenceCollector
from app.modules.diagnosis.repository import DiagnosisRepository
from app.modules.diagnosis.schemas import DiagnosisResult


class FailureDiagnosisService:
    """Coordinates read-only evidence collection, classification, and cause analysis."""

    def __init__(
        self,
        *,
        repository: DiagnosisRepository | None = None,
        evidence_collector: FailureEvidenceCollector | None = None,
        classifier: FailureClassifier | None = None,
        analyzer: FailureCauseAnalyzer | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._repo = repository or DiagnosisRepository()
        self._collector = evidence_collector or FailureEvidenceCollector()
        self._classifier = classifier or FailureClassifier()
        self._analyzer = analyzer or FailureCauseAnalyzer()
        self._settings = settings

    def _stale_after_seconds(self, adapter_name: str | None = None) -> float:
        settings = self._settings if self._settings is not None else get_settings()
        timeout_seconds = (
            settings.resolve_execution_timeout(adapter_name)
            if isinstance(adapter_name, str) and adapter_name
            else float(settings.execution_timeout_seconds)
        )
        return float(timeout_seconds + settings.stale_attempt_grace_seconds)

    def _diagnose_loaded(
        self,
        session: Session,
        *,
        execution: Execution,
        action: ActionRequest,
    ) -> DiagnosisResult:
        now = utc_now()
        attempts = self._repo.list_attempts_for_execution(session, execution_id=execution.id)
        audit_events = self._repo.list_audit_events_for_execution(
            session,
            execution_id=execution.id,
        )
        latest_attempt = attempts[-1] if attempts else None
        adapter_name = (
            latest_attempt.request_metadata.get("adapter")
            if latest_attempt is not None and isinstance(latest_attempt.request_metadata, dict)
            else None
        )
        evidence = self._collector.collect(
            action=action,
            execution=execution,
            attempts=attempts,
            audit_events=audit_events,
            now=now,
            stale_after_seconds=self._stale_after_seconds(
                adapter_name if isinstance(adapter_name, str) else None
            ),
        )
        classification = self._classifier.classify(evidence)
        analysis = self._analyzer.analyze(evidence, classification)

        return DiagnosisResult(
            execution_id=analysis.execution_id,
            action_id=analysis.action_id,
            category=analysis.category,
            severity=analysis.severity,
            certainty=analysis.certainty,
            summary=analysis.summary,
            evidence=list(analysis.evidence),
            may_have_executed=analysis.may_have_executed,
            latest_attempt_number=analysis.latest_attempt_number,
            diagnosed_at=now,
        )

    def diagnose_for_agent(
        self,
        session: Session,
        *,
        agent: Agent,
        execution_id: UUID,
    ) -> DiagnosisResult:
        """Diagnose an execution owned by ``agent`` (raises 404 if missing or cross-agent)."""
        loaded = self._repo.get_execution_and_action_for_agent(
            session,
            execution_id=execution_id,
            agent_id=agent.id,
        )
        if loaded is None:
            raise ResourceNotFoundError(
                "Execution was not found.",
                code="EXECUTION_NOT_FOUND",
            )
        execution, action = loaded
        return self._diagnose_loaded(session, execution=execution, action=action)

    def diagnose_for_reviewer(
        self,
        session: Session,
        *,
        execution_id: UUID,
    ) -> DiagnosisResult:
        """Diagnose any existing execution under authenticated reviewer scope (404 if missing)."""
        loaded = self._repo.get_execution_and_action(session, execution_id=execution_id)
        if loaded is None:
            raise ResourceNotFoundError(
                "Execution was not found.",
                code="EXECUTION_NOT_FOUND",
            )
        execution, action = loaded
        return self._diagnose_loaded(session, execution=execution, action=action)
