"""Live PostgreSQL 16 integration tests for Week 6 Step 6C Dashboard Backend APIs."""

from __future__ import annotations

from collections.abc import Generator
from datetime import timedelta
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    APIKeyHashAlgorithm,
    ApprovalStatus,
    AuditActorType,
    ExecutionAttemptStatus,
    ExecutionState,
    RecoveryAction,
    RecoveryDecisionStatus,
    RiskLevel,
)
from app.core.security import generate_api_key
from app.db.base import utc_now
from app.db.models import (
    ActionRequest,
    Agent,
    AgentAPIKey,
    Approval,
    AuditEvent,
    Execution,
    ExecutionAttempt,
    RecoveryDecision,
    RiskAssessment,
)
from app.db.session import get_session_factory
from app.main import create_app

pytestmark = pytest.mark.integration

_REVIEWER_KEY = "rev_dashboard_integration_key_0123456789abcdef"
_REVIEWER_ID = "dashboard-admin"
_REV_HEADERS = {
    "X-Reviewer-Key": _REVIEWER_KEY,
    "X-Reviewer-ID": _REVIEWER_ID,
}


def _dashboard_settings() -> Settings:
    base = get_settings()
    return base.model_copy(update={"reviewer_api_key": SecretStr(_REVIEWER_KEY)})


def _cleanup(agent_ids: list[UUID]) -> None:
    if not agent_ids:
        return
    with get_session_factory()() as session:
        action_ids = list(
            session.execute(select(ActionRequest.id).where(ActionRequest.agent_id.in_(agent_ids)))
            .scalars()
            .all()
        )
        session.execute(delete(AuditEvent).where(AuditEvent.agent_id.in_(agent_ids)))
        if action_ids:
            exec_ids = list(
                session.execute(select(Execution.id).where(Execution.action_id.in_(action_ids)))
                .scalars()
                .all()
            )
            if exec_ids:
                session.execute(
                    delete(RecoveryDecision).where(RecoveryDecision.execution_id.in_(exec_ids))
                )
                session.execute(
                    delete(ExecutionAttempt).where(ExecutionAttempt.execution_id.in_(exec_ids))
                )
                session.execute(delete(Execution).where(Execution.id.in_(exec_ids)))
            session.execute(delete(Approval).where(Approval.action_id.in_(action_ids)))
            session.execute(delete(RiskAssessment).where(RiskAssessment.action_id.in_(action_ids)))
            session.execute(delete(ActionRequest).where(ActionRequest.id.in_(action_ids)))
        session.execute(delete(AgentAPIKey).where(AgentAPIKey.agent_id.in_(agent_ids)))
        session.execute(delete(Agent).where(Agent.id.in_(agent_ids)))
        session.commit()


def _table_counts(session: Session) -> dict[str, int]:
    models = (
        Agent,
        AgentAPIKey,
        ActionRequest,
        RiskAssessment,
        Approval,
        Execution,
        ExecutionAttempt,
        RecoveryDecision,
        AuditEvent,
    )
    return {
        model.__tablename__: int(session.execute(select(func.count(model.id))).scalar_one())
        for model in models
    }


@pytest.fixture
def dashboard_client(monkeypatch: pytest.MonkeyPatch) -> Generator[TestClient, None, None]:
    settings = _dashboard_settings()
    monkeypatch.setattr("app.modules.approvals.dependencies.get_settings", lambda: settings)
    app = create_app()
    with TestClient(app) as client:
        yield client


def test_dashboard_empty_overview_returns_zeros(dashboard_client: TestClient) -> None:
    response = dashboard_client.get("/api/v1/dashboard/overview", headers=_REV_HEADERS)
    assert response.status_code == 200
    body = response.json()
    assert all(value == 0 for value in body.values())
    assert set(body.keys()) == {
        "total_agents",
        "active_agents",
        "inactive_agents",
        "total_actions",
        "actions_awaiting_approval",
        "actions_approved",
        "actions_rejected",
        "actions_executing",
        "actions_escalated",
        "successful_executions",
        "failed_executions",
        "unknown_executions",
        "pending_recovery_decisions",
    }


def test_dashboard_all_12_endpoints_filters_counts_and_read_only(
    dashboard_client: TestClient,
) -> None:
    now = utc_now()
    tag = uuid4().hex[:8]
    agent_ids: list[UUID] = []

    fake_claim_token = f"claim_secret_{tag}"
    fake_idem_internal = f"internal_idem_secret_{tag}"
    fake_idem_caller = f"caller_idem_secret_{tag}"
    fake_error_msg = f"internal_stacktrace_secret_{tag}"
    fake_api_key_in_audit = f"ag_dev_audit_secret_{tag}"
    fake_payload_secret = f"payload_secret_{tag}"
    fake_context_secret = f"context_secret_{tag}"

    try:
        with get_session_factory()() as session:
            pepper = get_settings().api_key_pepper.get_secret_value()
            gen1 = generate_api_key(AgentEnvironment.PRODUCTION, pepper=pepper)
            gen2 = generate_api_key(AgentEnvironment.DEVELOPMENT, pepper=pepper)

            agent_active = Agent(
                name=f"dash-alpha-{tag}",
                environment=AgentEnvironment.PRODUCTION.value,
                status=AgentStatus.ACTIVE.value,
                created_at=now - timedelta(hours=2),
                updated_at=now - timedelta(hours=2),
            )
            agent_suspended = Agent(
                name=f"dash-beta-{tag}",
                environment=AgentEnvironment.DEVELOPMENT.value,
                status=AgentStatus.SUSPENDED.value,
                created_at=now - timedelta(hours=1),
                updated_at=now - timedelta(hours=1),
            )
            session.add_all([agent_active, agent_suspended])
            session.flush()
            agent_ids.extend([agent_active.id, agent_suspended.id])

            key1 = AgentAPIKey(
                agent_id=agent_active.id,
                name="prod-key",
                key_prefix=gen1.key_prefix,
                key_hash=gen1.key_hash,
                hash_algorithm=APIKeyHashAlgorithm.HMAC_SHA256.value,
            )
            key2 = AgentAPIKey(
                agent_id=agent_suspended.id,
                name="dev-key",
                key_prefix=gen2.key_prefix,
                key_hash=gen2.key_hash,
                hash_algorithm=APIKeyHashAlgorithm.HMAC_SHA256.value,
            )
            session.add_all([key1, key2])

            act_awaiting = ActionRequest(
                agent_id=agent_active.id,
                action_type="payment.refund",
                name="Refund High Value",
                description="Needs human approval",
                requested_payload={"amount": 500, "secret": fake_payload_secret},
                context={"customer_tier": "vip", "token": fake_context_secret},
                idempotency_key=f"{fake_idem_caller}-1",
                status=ActionState.AWAITING_APPROVAL.value,
                policy_snapshot={
                    "final_effect": "REQUIRE_APPROVAL",
                    "reason_code": "AMOUNT_THRESHOLD",
                    "winning_policy_version": 2,
                    "evaluated_policy_count": 3,
                    "rules": {"internal_rule_secret": fake_payload_secret},
                },
                correlation_id=f"corr-await-{tag}",
                created_at=now - timedelta(minutes=50),
                updated_at=now - timedelta(minutes=50),
            )
            act_failed = ActionRequest(
                agent_id=agent_active.id,
                action_type="payment.payout",
                name="Payout Retry Case",
                requested_payload={"amount": 200},
                context={},
                idempotency_key=f"{fake_idem_caller}-2",
                status=ActionState.FAILED.value,
                policy_snapshot={},
                correlation_id=f"corr-fail-{tag}",
                created_at=now - timedelta(minutes=40),
                updated_at=now - timedelta(minutes=40),
            )
            act_succeeded = ActionRequest(
                agent_id=agent_suspended.id,
                action_type="inventory.read",
                name="Read Stock",
                requested_payload={},
                context={},
                idempotency_key=f"{fake_idem_caller}-3",
                status=ActionState.COMPLETED.value,
                policy_snapshot={},
                correlation_id=f"corr-ok-{tag}",
                created_at=now - timedelta(minutes=30),
                updated_at=now - timedelta(minutes=30),
            )
            act_unknown = ActionRequest(
                agent_id=agent_active.id,
                action_type="payment.refund",
                name="Refund Timed Out",
                requested_payload={},
                context={},
                idempotency_key=f"{fake_idem_caller}-4",
                status=ActionState.EXECUTING.value,
                policy_snapshot={},
                correlation_id=f"corr-unk-{tag}",
                created_at=now - timedelta(minutes=20),
                updated_at=now - timedelta(minutes=20),
            )
            session.add_all([act_awaiting, act_failed, act_succeeded, act_unknown])
            session.flush()

            risk = RiskAssessment(
                action_id=act_awaiting.id,
                risk_score=72,
                risk_level=RiskLevel.HIGH.value,
                reason="High refund amount",
                factors={"raw_detail": fake_payload_secret},
                evaluated_policy_version=2,
            )
            approval = Approval(
                action_id=act_awaiting.id,
                status=ApprovalStatus.PENDING.value,
                reason="Exceeds threshold",
                expires_at=now + timedelta(hours=1),
                created_at=now - timedelta(minutes=45),
                updated_at=now - timedelta(minutes=45),
            )
            session.add_all([risk, approval])

            # Execution with 2 attempts — MUST count as 1 logical execution, NOT 2.
            exec_failed = Execution(
                action_id=act_failed.id,
                status=ExecutionState.FAILED.value,
                idempotency_key=f"{fake_idem_internal}-fail",
                external_reference="ext-fail-1",
                error={"message": fake_error_msg},
                result={"raw": fake_payload_secret},
                created_at=now - timedelta(minutes=38),
                completed_at=now - timedelta(minutes=35),
                updated_at=now - timedelta(minutes=35),
            )
            exec_succeeded = Execution(
                action_id=act_succeeded.id,
                status=ExecutionState.SUCCEEDED.value,
                idempotency_key=f"{fake_idem_internal}-ok",
                external_reference="ext-ok-1",
                verified_at=now - timedelta(minutes=25),
                created_at=now - timedelta(minutes=28),
                completed_at=now - timedelta(minutes=26),
                updated_at=now - timedelta(minutes=25),
            )
            exec_unknown = Execution(
                action_id=act_unknown.id,
                status=ExecutionState.UNKNOWN.value,
                idempotency_key=f"{fake_idem_internal}-unk",
                external_reference="ext-unk-1",
                created_at=now - timedelta(minutes=18),
                updated_at=now - timedelta(minutes=18),
            )
            session.add_all([exec_failed, exec_succeeded, exec_unknown])
            session.flush()

            att1 = ExecutionAttempt(
                execution_id=exec_failed.id,
                attempt_number=1,
                status=ExecutionAttemptStatus.FAILED.value,
                error_type="PROVIDER_5XX",
                error_message=fake_error_msg,
                request_metadata={"raw": fake_payload_secret},
                response_metadata={"raw": fake_context_secret},
                started_at=now - timedelta(minutes=38),
                completed_at=now - timedelta(minutes=37),
            )
            att2 = ExecutionAttempt(
                execution_id=exec_failed.id,
                attempt_number=2,
                status=ExecutionAttemptStatus.FAILED.value,
                error_type="PROVIDER_4XX",
                error_message=fake_error_msg,
                started_at=now - timedelta(minutes=36),
                completed_at=now - timedelta(minutes=35),
            )
            att_ok = ExecutionAttempt(
                execution_id=exec_succeeded.id,
                attempt_number=1,
                status=ExecutionAttemptStatus.SUCCEEDED.value,
                external_reference="ext-ok-1",
                started_at=now - timedelta(minutes=28),
                completed_at=now - timedelta(minutes=26),
            )
            att_unk = ExecutionAttempt(
                execution_id=exec_unknown.id,
                attempt_number=1,
                status=ExecutionAttemptStatus.TIMEOUT.value,
                error_type="TIMEOUT",
                started_at=now - timedelta(minutes=18),
                completed_at=now - timedelta(minutes=17),
            )
            session.add_all([att1, att2, att_ok, att_unk])
            session.flush()

            dec_pending = RecoveryDecision(
                execution_id=exec_unknown.id,
                execution_attempt_id=att_unk.id,
                recovery_action=RecoveryAction.RECONCILE.value,
                status=RecoveryDecisionStatus.PENDING.value,
                reason="Timeout requires reconciliation",
                details={
                    "diagnosis_category": "PROVIDER_TIMEOUT",
                    "diagnosis_certainty": "POTENTIALLY_EXECUTED",
                    "risk_level": "HIGH",
                    "is_financial": True,
                    "requires_human_approval": True,
                    "max_total_attempts": 3,
                    "current_attempt_count": 1,
                    "eligibility_reason_codes": ["RECONCILE_REQUIRED"],
                    "claim_token": fake_claim_token,
                    "idempotency_key": fake_idem_internal,
                },
                created_at=now - timedelta(minutes=15),
                updated_at=now - timedelta(minutes=15),
            )
            dec_executed = RecoveryDecision(
                execution_id=exec_failed.id,
                execution_attempt_id=att1.id,
                recovery_action=RecoveryAction.RETRY.value,
                status=RecoveryDecisionStatus.EXECUTED.value,
                reason="Transient failure retried once",
                decided_by="ops-reviewer",
                decided_at=now - timedelta(minutes=34),
                created_at=now - timedelta(minutes=36),
                updated_at=now - timedelta(minutes=34),
            )
            session.add_all([dec_pending, dec_executed])

            audit1 = AuditEvent(
                action_id=act_unknown.id,
                execution_id=exec_unknown.id,
                agent_id=agent_active.id,
                event_type="execution.verification_attempted",
                actor_type=AuditActorType.SYSTEM.value,
                actor_id="verifier",
                description="Verification started",
                event_data={
                    "outcome": "INDETERMINATE",
                    "attempt_number": 1,
                    "claim_token": fake_claim_token,
                    "idempotency_key": fake_idem_internal,
                    "api_key": fake_api_key_in_audit,
                    "error_message": fake_error_msg,
                },
                correlation_id=f"corr-unk-{tag}",
                created_at=now - timedelta(minutes=14),
            )
            audit2 = AuditEvent(
                action_id=act_awaiting.id,
                agent_id=agent_active.id,
                event_type="action.evaluated",
                actor_type=AuditActorType.POLICY_ENGINE.value,
                actor_id="policy-engine",
                description="Action requires approval",
                event_data={
                    "final_effect": "REQUIRE_APPROVAL",
                    "risk_score": 72,
                    "safe_summary": fake_payload_secret,
                },
                correlation_id=f"corr-await-{tag}",
                created_at=now - timedelta(minutes=48),
            )
            session.add_all([audit1, audit2])
            session.commit()

            counts_before = _table_counts(session)
            saved_ids = {
                "active_agent": agent_active.id,
                "suspended_agent": agent_suspended.id,
                "act_awaiting": act_awaiting.id,
                "act_failed": act_failed.id,
                "exec_failed": exec_failed.id,
                "exec_succeeded": exec_succeeded.id,
                "exec_unknown": exec_unknown.id,
                "dec_pending": dec_pending.id,
                "dec_executed": dec_executed.id,
                "key1_hash": gen1.key_hash,
                "key1_prefix": gen1.key_prefix,
            }

        # 1. Overview
        r_ov = dashboard_client.get("/api/v1/dashboard/overview", headers=_REV_HEADERS)
        assert r_ov.status_code == 200
        assert r_ov.json() == {
            "total_agents": 2,
            "active_agents": 1,
            "inactive_agents": 1,
            "total_actions": 4,
            "actions_awaiting_approval": 1,
            "actions_approved": 0,
            "actions_rejected": 0,
            "actions_executing": 1,
            "actions_escalated": 0,
            "successful_executions": 1,
            "failed_executions": 1,
            "unknown_executions": 1,
            "pending_recovery_decisions": 1,
        }

        # 2. List agents + filters + pagination
        r_agents = dashboard_client.get(
            f"/api/v1/dashboard/agents?search=alpha-{tag}&status=ACTIVE&environment=production",
            headers=_REV_HEADERS,
        )
        assert r_agents.status_code == 200
        assert r_agents.json()["total"] == 1
        assert r_agents.json()["items"][0]["id"] == str(saved_ids["active_agent"])

        r_agents_page = dashboard_client.get(
            "/api/v1/dashboard/agents?limit=1&offset=1", headers=_REV_HEADERS
        )
        assert r_agents_page.status_code == 200
        assert r_agents_page.json()["total"] == 2
        assert len(r_agents_page.json()["items"]) == 1

        # 3. Agent detail (logical execution counts, not attempt counts)
        r_ag_det = dashboard_client.get(
            f"/api/v1/dashboard/agents/{saved_ids['active_agent']}", headers=_REV_HEADERS
        )
        assert r_ag_det.status_code == 200
        assert r_ag_det.json()["stats"] == {
            "total_actions": 3,
            "actions_awaiting_approval": 1,
            "actions_escalated": 0,
            "successful_executions": 0,
            "failed_executions": 1,
            "unknown_executions": 1,
            "pending_recovery_decisions": 1,
        }

        # 4. List actions + filters + date range
        date_from = (now - timedelta(minutes=35)).isoformat()
        r_acts = dashboard_client.get(
            "/api/v1/dashboard/actions",
            params={"created_from": date_from, "limit": 10, "offset": 0},
            headers=_REV_HEADERS,
        )
        assert r_acts.status_code == 200
        assert r_acts.json()["total"] == 2

        r_acts_corr = dashboard_client.get(
            f"/api/v1/dashboard/actions?correlation_id=corr-await-{tag}",
            headers=_REV_HEADERS,
        )
        assert r_acts_corr.status_code == 200
        assert r_acts_corr.json()["total"] == 1
        assert r_acts_corr.json()["items"][0]["agent_name"] == f"dash-alpha-{tag}"

        # 5. Action detail
        r_act_det = dashboard_client.get(
            f"/api/v1/dashboard/actions/{saved_ids['act_awaiting']}", headers=_REV_HEADERS
        )
        assert r_act_det.status_code == 200
        act_det = r_act_det.json()
        assert act_det["policy"]["final_effect"] == "REQUIRE_APPROVAL"
        assert act_det["risk_assessment"]["risk_score"] == 72
        assert act_det["approval"]["status"] == "PENDING"
        assert len(act_det["audit_events"]) == 1

        # 6. Approvals
        r_apps = dashboard_client.get(
            "/api/v1/dashboard/approvals?status=PENDING", headers=_REV_HEADERS
        )
        assert r_apps.status_code == 200
        assert r_apps.json()["total"] == 1

        # 7. Executions (attempt_count populated without duplicating rows)
        r_execs = dashboard_client.get("/api/v1/dashboard/executions", headers=_REV_HEADERS)
        assert r_execs.status_code == 200
        assert r_execs.json()["total"] == 3
        by_id = {row["id"]: row for row in r_execs.json()["items"]}
        assert by_id[str(saved_ids["exec_failed"])]["attempt_count"] == 2
        assert by_id[str(saved_ids["exec_succeeded"])]["attempt_count"] == 1

        # 8. Execution detail
        r_ex_det = dashboard_client.get(
            f"/api/v1/dashboard/executions/{saved_ids['exec_failed']}", headers=_REV_HEADERS
        )
        assert r_ex_det.status_code == 200
        ex_det = r_ex_det.json()
        assert [a["attempt_number"] for a in ex_det["attempts"]] == [1, 2]
        assert ex_det["diagnosis"] is not None
        assert ex_det["verification_status"] == "NOT_APPLICABLE"
        assert len(ex_det["recovery_decisions"]) == 1

        r_ex_ok = dashboard_client.get(
            f"/api/v1/dashboard/executions/{saved_ids['exec_succeeded']}", headers=_REV_HEADERS
        )
        assert r_ex_ok.status_code == 200
        assert r_ex_ok.json()["verification_status"] == "VERIFIED"

        # 9. Execution diagnosis
        r_diag = dashboard_client.get(
            f"/api/v1/dashboard/executions/{saved_ids['exec_unknown']}/diagnosis",
            headers=_REV_HEADERS,
        )
        assert r_diag.status_code == 200
        assert r_diag.json()["may_have_executed"] is True
        assert r_diag.json()["suggested_next_step"] == "RECONCILE"

        # 10. Recovery decisions
        r_decs = dashboard_client.get(
            "/api/v1/dashboard/recovery-decisions?status=PENDING&recovery_action=RECONCILE",
            headers=_REV_HEADERS,
        )
        assert r_decs.status_code == 200
        assert r_decs.json()["total"] == 1

        # 11. Recovery decision detail
        r_dec_det = dashboard_client.get(
            f"/api/v1/dashboard/recovery-decisions/{saved_ids['dec_pending']}",
            headers=_REV_HEADERS,
        )
        assert r_dec_det.status_code == 200
        dec_det = r_dec_det.json()
        assert dec_det["diagnosis_category"] == "PROVIDER_TIMEOUT"
        assert dec_det["is_financial"] is True
        assert dec_det["eligibility_reason_codes"] == ["RECONCILE_REQUIRED"]

        # 12. Audit events
        r_aud = dashboard_client.get(
            "/api/v1/dashboard/audit-events?actor_type=SYSTEM", headers=_REV_HEADERS
        )
        assert r_aud.status_code == 200
        assert r_aud.json()["total"] == 1
        assert r_aud.json()["items"][0]["event_data"] == {
            "outcome": "INDETERMINATE",
            "attempt_number": 1,
        }

        # Verify NO secret/internal value leaked across ANY response body.
        all_responses = [
            r_ov,
            r_agents,
            r_agents_page,
            r_ag_det,
            r_acts,
            r_acts_corr,
            r_act_det,
            r_apps,
            r_execs,
            r_ex_det,
            r_ex_ok,
            r_diag,
            r_decs,
            r_dec_det,
            r_aud,
        ]
        combined_text = "\n".join(resp.text for resp in all_responses)
        for forbidden in (
            _REVIEWER_KEY,
            saved_ids["key1_hash"],
            saved_ids["key1_prefix"],
            fake_claim_token,
            fake_idem_internal,
            fake_idem_caller,
            fake_error_msg,
            fake_api_key_in_audit,
            fake_payload_secret,
            fake_context_secret,
        ):
            assert forbidden not in combined_text, (
                f"Secret leaked in dashboard response: {forbidden}"
            )

        # 404 on unknown UUIDs.
        missing_id = uuid4()
        for path in (
            f"/api/v1/dashboard/agents/{missing_id}",
            f"/api/v1/dashboard/actions/{missing_id}",
            f"/api/v1/dashboard/executions/{missing_id}",
            f"/api/v1/dashboard/executions/{missing_id}/diagnosis",
            f"/api/v1/dashboard/recovery-decisions/{missing_id}",
        ):
            assert dashboard_client.get(path, headers=_REV_HEADERS).status_code == 404

        # Verify strictly read-only: ZERO writes or new audit events.
        with get_session_factory()() as session:
            counts_after = _table_counts(session)
        assert counts_after == counts_before
    finally:
        _cleanup(agent_ids)


def test_dashboard_recovery_reason_sanitization_preserves_db_history(
    dashboard_client: TestClient,
) -> None:
    """Verify list, detail, and execution-detail endpoints redact secrets in reason text."""
    now = utc_now()
    tag = uuid4().hex[:8]
    agent_ids: list[UUID] = []

    fake_ag_key = "ag_" + "dev_" + "abcdef123." + ("Z" * 24)
    fake_bearer = "Bearer " + "SyntheticBearerSecretValue1234"
    fake_claim = f"claim_reason_secret_{tag}"
    fake_exec_idem = "ag_" + "exec_" + ("deadbeef" * 4)
    raw_reason = (
        f"Provider rejected retry; key={fake_ag_key} {fake_bearer} "
        f"claim_token={fake_claim} idempotency_key={fake_exec_idem}. Manual review required."
    )

    try:
        with get_session_factory()() as session:
            agent = Agent(
                name=f"reason-san-{tag}",
                environment=AgentEnvironment.DEVELOPMENT.value,
                status=AgentStatus.ACTIVE.value,
            )
            session.add(agent)
            session.flush()
            agent_ids.append(agent.id)

            action = ActionRequest(
                agent_id=agent.id,
                action_type="payment.refund",
                name="Reason Redaction Test",
                requested_payload={},
                context={},
                idempotency_key=f"idem-reason-{tag}",
                status=ActionState.FAILED.value,
                policy_snapshot={},
                correlation_id=f"corr-reason-{tag}",
            )
            session.add(action)
            session.flush()

            execution = Execution(
                action_id=action.id,
                status=ExecutionState.FAILED.value,
                idempotency_key=f"internal-exec-reason-{tag}",
            )
            session.add(execution)
            session.flush()

            decision = RecoveryDecision(
                execution_id=execution.id,
                recovery_action=RecoveryAction.ESCALATE.value,
                status=RecoveryDecisionStatus.PENDING.value,
                reason=raw_reason,
                created_at=now,
                updated_at=now,
            )
            session.add(decision)
            session.commit()
            exec_id = execution.id
            dec_id = decision.id

        r_list = dashboard_client.get(
            f"/api/v1/dashboard/recovery-decisions?execution_id={exec_id}",
            headers=_REV_HEADERS,
        )
        r_detail = dashboard_client.get(
            f"/api/v1/dashboard/recovery-decisions/{dec_id}",
            headers=_REV_HEADERS,
        )
        r_exec = dashboard_client.get(
            f"/api/v1/dashboard/executions/{exec_id}",
            headers=_REV_HEADERS,
        )

        for resp in (r_list, r_detail, r_exec):
            assert resp.status_code == 200
            assert "Manual review required." in resp.text
            assert "[REDACTED]" in resp.text
            for secret in (
                fake_ag_key,
                "SyntheticBearerSecretValue1234",
                fake_claim,
                fake_exec_idem,
            ):
                assert secret not in resp.text, f"Secret leaked via {resp.url}: {secret}"

        # Confirm persisted DB row was NOT modified (read-side sanitization only).
        with get_session_factory()() as session:
            persisted = session.get(RecoveryDecision, dec_id)
            assert persisted is not None
            assert persisted.reason == raw_reason
    finally:
        _cleanup(agent_ids)
