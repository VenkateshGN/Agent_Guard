"""PostgreSQL integration tests for Step 1B Identity & Policy ORM models.

These tests require a live PostgreSQL instance (via docker compose) and are skipped cleanly
when PostgreSQL is unreachable so offline test runs remain honest about verification status.
"""

from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from hashlib import sha256

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.enums import AgentEnvironment, AgentStatus, PolicyEffect, PolicyStatus
from app.db.base import Base
from app.db.models import Agent, AgentAPIKey, AgentPermission, Policy
from app.db.session import get_engine

pytestmark = pytest.mark.integration


@pytest.fixture
def pg_session() -> Generator[Session, None, None]:
    """Yield a transactional PostgreSQL session that rolls back after each test."""
    engine = get_engine()
    try:
        connection = engine.connect()
    except SQLAlchemyError as exc:
        pytest.skip(f"PostgreSQL unavailable for integration tests: {exc.__class__.__name__}")

    outer_tx = connection.begin()
    try:
        Base.metadata.create_all(bind=connection)
        session = Session(bind=connection, join_transaction_mode="create_savepoint")
        try:
            yield session
        finally:
            session.close()
    finally:
        outer_tx.rollback()
        connection.close()


def test_agent_policy_permission_and_api_key_round_trip(pg_session: Session) -> None:
    """Persist and reload all four Step 1B models including JSONB rules and UTC timestamps."""
    agent = Agent(
        name="billing-refund-agent",
        description="Handles customer refund requests",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=AgentStatus.ACTIVE.value,
        metadata_={"team": "payments", "framework": "langgraph"},
    )
    policy = Policy(
        name="refund-limit",
        description="Require approval above $500",
        version=1,
        action_type="payment.refund",
        effect=PolicyEffect.REQUIRE_APPROVAL.value,
        priority=10,
        status=PolicyStatus.ACTIVE.value,
        rules={"max_auto_amount": 500, "currency": "USD", "require_idempotency_key": True},
    )
    api_key = AgentAPIKey(
        agent=agent,
        name="dev-key-1",
        key_prefix="ag_dev_ab12",
        key_hash=sha256(b"example-random-secret").hexdigest(),
        expires_at=datetime.now(UTC) + timedelta(days=90),
    )
    permission = AgentPermission(agent=agent, policy=policy, granted_by="admin@local")

    pg_session.add_all([agent, policy, api_key, permission])
    pg_session.flush()

    loaded_agent = pg_session.execute(
        select(Agent).where(Agent.name == "billing-refund-agent")
    ).scalar_one()
    assert loaded_agent.created_at.tzinfo is not None
    assert loaded_agent.metadata_ == {"team": "payments", "framework": "langgraph"}
    assert len(loaded_agent.api_keys) == 1
    assert len(loaded_agent.permissions) == 1
    assert loaded_agent.permissions[0].policy.rules["max_auto_amount"] == 500


def test_duplicate_agent_policy_permission_rejected(pg_session: Session) -> None:
    """Unique constraint prevents assigning the same policy twice to one agent."""
    agent = Agent(name="dup-test-agent")
    policy = Policy(name="dup-test-policy", version=1, rules={"allowed": True})
    pg_session.add_all([agent, policy])
    pg_session.flush()

    pg_session.add(AgentPermission(agent_id=agent.id, policy_id=policy.id))
    pg_session.flush()

    pg_session.add(AgentPermission(agent_id=agent.id, policy_id=policy.id))
    with pytest.raises(IntegrityError):
        pg_session.flush()
    pg_session.rollback()


def test_restrict_prevents_deleting_assigned_policy(pg_session: Session) -> None:
    """ON DELETE RESTRICT blocks deleting a policy still referenced by agent_permissions."""
    agent = Agent(name="restrict-agent")
    policy = Policy(name="restrict-policy", version=1)
    pg_session.add_all([agent, policy])
    pg_session.flush()
    pg_session.add(AgentPermission(agent_id=agent.id, policy_id=policy.id))
    pg_session.flush()

    pg_session.delete(policy)
    with pytest.raises(IntegrityError):
        pg_session.flush()
    pg_session.rollback()


def test_short_api_key_hash_rejected_by_check_constraint(pg_session: Session) -> None:
    """CHECK constraint rejects plaintext-length strings stored as key_hash."""
    agent = Agent(name="hash-check-agent")
    pg_session.add(agent)
    pg_session.flush()

    pg_session.add(
        AgentAPIKey(
            agent_id=agent.id,
            name="bad-key",
            key_prefix="ag_bad_12",
            key_hash="too-short-not-a-hash",
        )
    )
    with pytest.raises(IntegrityError):
        pg_session.flush()
    pg_session.rollback()
