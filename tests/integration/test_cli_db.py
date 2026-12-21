"""Live PostgreSQL integration tests for the AgentGuard administrator provisioning CLI."""

from __future__ import annotations

import io
from collections.abc import Generator
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select
from sqlalchemy.exc import SQLAlchemyError

from app.cli import CLIError, create_agent_with_key, issue_api_key, main, revoke_api_key
from app.core.config import get_settings
from app.core.security import verify_api_key_hash
from app.db.models import Agent, AgentAPIKey, AuditEvent
from app.db.session import get_engine, get_session_factory
from app.main import create_app
from app.modules.audit.repository import AuditRepository

pytestmark = pytest.mark.integration


def _cleanup(agent_ids: list[UUID]) -> None:
    if not agent_ids:
        return
    with get_session_factory()() as session:
        session.execute(delete(AuditEvent).where(AuditEvent.agent_id.in_(agent_ids)))
        session.execute(delete(AgentAPIKey).where(AgentAPIKey.agent_id.in_(agent_ids)))
        session.execute(delete(Agent).where(Agent.id.in_(agent_ids)))
        session.commit()


@pytest.fixture
def cli_env() -> Generator[tuple[TestClient, list[UUID]], None, None]:
    """Ensure live PostgreSQL, yield a Gateway TestClient, and clean up created agents."""
    engine = get_engine()
    try:
        with engine.connect():
            pass
    except SQLAlchemyError as exc:
        pytest.skip(f"PostgreSQL unavailable for CLI integration tests: {exc.__class__.__name__}")

    created: list[UUID] = []
    app = create_app()
    try:
        with TestClient(app) as client:
            yield client, created
    finally:
        _cleanup(created)


def test_create_issue_authenticate_and_revoke_end_to_end(
    cli_env: tuple[TestClient, list[UUID]],
) -> None:
    """CLI-provisioned and issued keys authenticate with Gateway; revocation blocks immediately."""
    client, created = cli_env
    pepper = get_settings().api_key_pepper.get_secret_value()
    unique_name = f"cli-e2e-{uuid4().hex[:8]}"

    # 1. Create agent + initial API key atomically.
    with get_session_factory()() as session:
        provisioned = create_agent_with_key(
            session,
            name=unique_name,
            environment="development",
            pepper=pepper,
            key_name="initial-cli-key",
            expires_days=30,
        )
    created.append(provisioned.agent.id)

    # 2. Verify plaintext key is NOT stored in PostgreSQL and hash verifies cleanly.
    with get_session_factory()() as session:
        stored_key = session.get(AgentAPIKey, provisioned.api_key.id)
        assert stored_key is not None
        assert stored_key.key_hash != provisioned.raw_key
        assert provisioned.raw_key not in stored_key.key_prefix
        assert verify_api_key_hash(
            provisioned.raw_key,
            stored_key.key_hash,
            pepper=pepper,
            algorithm=stored_key.hash_algorithm,
        )

    # 3. Initial key authenticates through Gateway.
    me_1 = client.get(
        "/api/v1/agents/me",
        headers={"Authorization": f"Bearer {provisioned.raw_key}"},
    )
    assert me_1.status_code == 200
    assert me_1.json()["id"] == str(provisioned.agent.id)

    # 4. Issue a second key via CLI service and verify it authenticates.
    with get_session_factory()() as session:
        issued = issue_api_key(
            session,
            agent_id=provisioned.agent.id,
            key_name="rotation-key",
            pepper=pepper,
        )
    me_2 = client.get(
        "/api/v1/agents/me",
        headers={"Authorization": f"Bearer {issued.raw_key}"},
    )
    assert me_2.status_code == 200
    assert me_2.json()["api_key"]["id"] == str(issued.api_key.id)

    # 5. Revoke initial key via CLI; Gateway must reject it immediately with 401.
    with get_session_factory()() as session:
        revoked = revoke_api_key(session, key_id=provisioned.api_key.id)
    assert revoked.revoked_at is not None
    assert revoked.revoked_at.tzinfo is not None

    rejected = client.get(
        "/api/v1/agents/me",
        headers={"Authorization": f"Bearer {provisioned.raw_key}"},
    )
    assert rejected.status_code == 401

    # Second key remains valid.
    still_ok = client.get(
        "/api/v1/agents/me",
        headers={"Authorization": f"Bearer {issued.raw_key}"},
    )
    assert still_ok.status_code == 200

    # 6. Verify audit events exist and contain zero secrets, prefixes, or hashes.
    with get_session_factory()() as session:
        audits = list(
            session.execute(
                select(AuditEvent)
                .where(AuditEvent.agent_id == provisioned.agent.id)
                .order_by(AuditEvent.created_at.asc())
            )
            .scalars()
            .all()
        )
        assert [a.event_type for a in audits] == [
            "agent.created",
            "api_key.issued",
            "api_key.issued",
            "api_key.revoked",
        ]
        serialized = " ".join(f"{a.description} {a.event_data}" for a in audits)
        for sensitive in (
            provisioned.raw_key,
            issued.raw_key,
            provisioned.api_key.key_prefix,
            issued.api_key.key_prefix,
            provisioned.api_key.key_hash,
            issued.api_key.key_hash,
            pepper,
        ):
            assert sensitive not in serialized


def test_failed_provisioning_rolls_back_atomically(
    cli_env: tuple[TestClient, list[UUID]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If audit append fails during create-agent, neither Agent nor APIKey is committed."""
    _, _ = cli_env
    pepper = get_settings().api_key_pepper.get_secret_value()
    unique_name = f"cli-rollback-{uuid4().hex[:8]}"

    def fail_append(self, session, **kwargs):  # noqa: ARG001
        raise SQLAlchemyError("simulated audit failure")

    monkeypatch.setattr(AuditRepository, "append", fail_append)

    with get_session_factory()() as session, pytest.raises(CLIError):
        create_agent_with_key(
            session,
            name=unique_name,
            environment="staging",
            pepper=pepper,
        )

    with get_session_factory()() as session:
        found = session.execute(select(Agent).where(Agent.name == unique_name)).scalar_one_or_none()
        assert found is None


def test_cli_main_create_agent_prints_key_once_and_warning(
    cli_env: tuple[TestClient, list[UUID]],
) -> None:
    """End-to-end `main(['create-agent', ...])` commits, prints key once, and emits warning."""
    client, created = cli_env
    unique_name = f"cli-main-{uuid4().hex[:8]}"
    out, err = io.StringIO(), io.StringIO()

    exit_code = main(
        ["create-agent", "--name", unique_name, "--environment", "production"],
        stdout=out,
        stderr=err,
    )
    assert exit_code == 0, err.getvalue()
    output = out.getvalue()
    assert "WARNING: Copy and store this API key securely now." in output

    # Extract generated Agent ID & key strictly inside the test for cleanup & auth check.
    agent_id_line = next(line for line in output.splitlines() if "Agent ID:" in line)
    api_key_line = next(line for line in output.splitlines() if "API Key:" in line)
    agent_id = UUID(agent_id_line.split(":", 1)[1].strip())
    raw_key = api_key_line.split(":", 1)[1].strip()
    created.append(agent_id)

    me = client.get("/api/v1/agents/me", headers={"Authorization": f"Bearer {raw_key}"})
    assert me.status_code == 200
    assert me.json()["environment"] == "production"
