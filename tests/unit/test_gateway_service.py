"""Unit tests for GatewayService idempotency, atomicity, and prefix-collision handling."""

from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi import Request
from sqlalchemy.exc import IntegrityError

from app.core.enums import AgentEnvironment, AgentStatus, APIKeyHashAlgorithm
from app.core.exceptions import (
    AuthenticationError,
    IdempotencyConflictError,
    InternalServerError,
)
from app.core.security import generate_api_key
from app.db.base import utc_now
from app.db.models.action_request import ActionRequest
from app.db.models.agent import Agent
from app.db.models.agent_api_key import AgentAPIKey
from app.modules.audit.repository import AuditRepository
from app.modules.gateway import dependencies
from app.modules.gateway.repository import GatewayRepository
from app.modules.gateway.schemas import ActionSubmitRequest
from app.modules.gateway.service import (
    GatewayService,
    action_matches_request,
    canonical_request_fingerprint,
)


def _make_agent() -> Agent:
    return Agent(
        id=uuid4(),
        name="unit-agent",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=AgentStatus.ACTIVE.value,
    )


def test_canonical_jsonb_comparison_semantics() -> None:
    """Canonical comparison ignores key order, equates 100/100.0, and separates bool from int."""
    fp_a = canonical_request_fingerprint(
        action_type="payment.refund",
        name="Refund",
        description=None,
        requested_payload={"b": 100, "a": 149.5, "flag": True},
        context={"y": 2, "x": 1},
    )
    fp_b = canonical_request_fingerprint(
        action_type="payment.refund",
        name="Refund",
        description=None,
        requested_payload={"flag": True, "a": 149.50, "b": 100.0},
        context={"x": 1, "y": 2},
    )
    fp_bool_vs_int = canonical_request_fingerprint(
        action_type="payment.refund",
        name="Refund",
        description=None,
        requested_payload={"b": 100, "a": 149.5, "flag": 1},
        context={"y": 2, "x": 1},
    )
    assert fp_a == fp_b
    assert fp_a != fp_bool_vs_int


def test_matching_replay_and_mismatched_conflict() -> None:
    """Existing action replays when canonical fields match and conflicts when they differ."""
    agent = _make_agent()
    existing = ActionRequest(
        id=uuid4(),
        agent_id=agent.id,
        action_type="payment.refund",
        name="Refund",
        description=None,
        requested_payload={"amount": 50.0, "currency": "USD"},
        context={"ticket": "t1"},
        idempotency_key="idem-1",
        status="RECEIVED",
        policy_snapshot={},
        correlation_id="corr_original",
    )
    matching = ActionSubmitRequest(
        action_type="payment.refund",
        name="Refund",
        requested_payload={"currency": "USD", "amount": 50},
        context={"ticket": "t1"},
    )
    mismatched = ActionSubmitRequest(
        action_type="payment.refund",
        name="Refund",
        requested_payload={"currency": "USD", "amount": 51},
        context={"ticket": "t1"},
    )
    assert action_matches_request(existing, matching) is True
    assert action_matches_request(existing, mismatched) is False

    gateway_repo = MagicMock(spec=GatewayRepository)
    audit_repo = MagicMock(spec=AuditRepository)
    gateway_repo.get_action_by_idempotency_key.return_value = existing
    service = GatewayService(gateway_repo=gateway_repo, audit_repo=audit_repo)
    session = MagicMock()

    result = service.submit_action(
        session,
        agent=agent,
        payload=matching,
        idempotency_key="idem-1",
        correlation_id="corr_new",
    )
    assert result.is_replay is True
    assert result.action.id == existing.id
    assert result.action.correlation_id == "corr_original"
    audit_repo.append.assert_not_called()
    gateway_repo.add_action_request.assert_not_called()

    with pytest.raises(IdempotencyConflictError):
        service.submit_action(
            session,
            agent=agent,
            payload=mismatched,
            idempotency_key="idem-1",
            correlation_id="corr_new",
        )


def test_audit_failure_rolls_back_action_creation() -> None:
    """When AuditRepository.append fails, session.rollback() runs and no commit occurs."""
    agent = _make_agent()
    gateway_repo = MagicMock(spec=GatewayRepository)
    audit_repo = MagicMock(spec=AuditRepository)
    gateway_repo.get_action_by_idempotency_key.return_value = None
    audit_repo.append.side_effect = IntegrityError("INSERT", {}, Exception("audit boom"))
    session = MagicMock()
    service = GatewayService(gateway_repo=gateway_repo, audit_repo=audit_repo)

    with pytest.raises(InternalServerError):
        service.submit_action(
            session,
            agent=agent,
            payload=ActionSubmitRequest(action_type="order.cancel", name="Cancel"),
            idempotency_key="idem-atomic",
            correlation_id="corr_atomic",
        )

    session.rollback.assert_called_once()
    session.commit.assert_not_called()


def test_unrelated_integrity_error_is_not_treated_as_idempotency_conflict() -> None:
    """IntegrityErrors from unrelated constraints return InternalServerError, not 409."""
    agent = _make_agent()
    gateway_repo = MagicMock(spec=GatewayRepository)
    audit_repo = MagicMock(spec=AuditRepository)
    gateway_repo.get_action_by_idempotency_key.return_value = None

    orig = Exception("foreign key violation")
    orig.diag = SimpleNamespace(constraint_name="fk_action_requests_agent_id_agents")
    gateway_repo.add_action_request.side_effect = IntegrityError("INSERT", {}, orig)

    session = MagicMock()
    service = GatewayService(gateway_repo=gateway_repo, audit_repo=audit_repo)

    with pytest.raises(InternalServerError):
        service.submit_action(
            session,
            agent=agent,
            payload=ActionSubmitRequest(action_type="order.cancel", name="Cancel"),
            idempotency_key="idem-fk-err",
            correlation_id="corr_fk",
        )

    session.rollback.assert_called_once()
    # Must NOT re-query as if it were an idempotency race.
    assert gateway_repo.get_action_by_idempotency_key.call_count == 1


def test_audit_repository_exposes_no_update_or_delete_methods() -> None:
    """AuditRepository enforces append-only design at the repository API level."""
    repo = AuditRepository()
    assert hasattr(repo, "append")
    for forbidden in ("update", "delete", "remove", "upsert", "edit"):
        assert not hasattr(repo, forbidden)


def test_ambiguous_prefix_collision_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """If two stored API key records verify, auth rejects with 401 and logs no key prefix."""
    import logging

    from app.core.config import get_settings

    caplog.set_level(logging.WARNING)
    pepper = get_settings().api_key_pepper.get_secret_value()
    gen = generate_api_key(AgentEnvironment.DEVELOPMENT, pepper=pepper)
    agent = _make_agent()
    now = utc_now()

    key_1 = AgentAPIKey(
        id=uuid4(),
        agent_id=agent.id,
        name="k1",
        key_prefix=gen.key_prefix,
        key_hash=gen.key_hash,
        hash_algorithm=APIKeyHashAlgorithm.HMAC_SHA256.value,
        created_at=now,
    )
    key_1.agent = agent
    key_2 = AgentAPIKey(
        id=uuid4(),
        agent_id=agent.id,
        name="k2",
        key_prefix=gen.key_prefix,
        key_hash=gen.key_hash,
        hash_algorithm=APIKeyHashAlgorithm.HMAC_SHA256.value,
        created_at=now,
    )
    key_2.agent = agent

    mock_repo = MagicMock(spec=GatewayRepository)
    mock_repo.find_api_keys_by_prefix.return_value = [key_1, key_2]
    monkeypatch.setattr(dependencies, "_gateway_repo", mock_repo)

    scope = {
        "type": "http",
        "headers": [(b"authorization", f"Bearer {gen.raw_key}".encode())],
    }
    request = Request(scope)

    with pytest.raises(AuthenticationError):
        dependencies.get_authenticated_agent(request=request, db=MagicMock())

    assert gen.key_prefix not in caplog.text
    assert gen.raw_key not in caplog.text
    assert gen.key_hash not in caplog.text
    assert pepper not in caplog.text
    collision_records = [r for r in caplog.records if "Ambiguous API key collision" in r.message]
    assert len(collision_records) == 1
    assert collision_records[0].candidate_count == 2
    assert collision_records[0].correlation_id.startswith("corr_")
    assert not hasattr(collision_records[0], "key_prefix")
