"""Security tests covering Bearer API key authentication, collisions, and credential secrecy."""

from __future__ import annotations

import logging
from collections.abc import Generator
from datetime import timedelta
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import SQLAlchemyError

from app.core.config import get_settings
from app.core.enums import AgentEnvironment, AgentStatus
from app.core.security import compute_api_key_hash, generate_api_key
from app.db.base import utc_now
from app.db.models import Agent, AgentAPIKey
from app.db.session import get_engine, get_session_factory
from app.main import create_app
from tests.integration.test_gateway_api import (
    _auth_headers,
    _cleanup_agents,
    _provision_agent_with_key,
)

pytestmark = pytest.mark.integration


@pytest.fixture
def sec_env() -> Generator[tuple[TestClient, list[UUID]], None, None]:
    """Yield a TestClient connected to live PostgreSQL and clean up created agents afterwards."""
    engine = get_engine()
    try:
        with engine.connect():
            pass
    except SQLAlchemyError as exc:
        pytest.skip(f"PostgreSQL unavailable for security tests: {exc.__class__.__name__}")

    created: list[UUID] = []
    app = create_app()
    try:
        with TestClient(app) as client:
            yield client, created
    finally:
        _cleanup_agents(created)


def test_all_invalid_credential_cases_return_identical_401(
    sec_env: tuple[TestClient, list[UUID]],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Every invalid auth condition returns the exact same generic 401 without leaking secrets."""
    client, created = sec_env
    caplog.set_level(logging.DEBUG)

    active_agent, active_key_row, active_raw = _provision_agent_with_key(label="sec-active")
    expired_agent, _, expired_raw = _provision_agent_with_key(expired=True, label="sec-exp")
    revoked_agent, _, revoked_raw = _provision_agent_with_key(revoked=True, label="sec-rev")
    created.extend([active_agent.id, expired_agent.id, revoked_agent.id])

    prefix, secret = active_raw.split(".", maxsplit=1)
    flipped_last = "A" if secret[-1] != "A" else "B"
    modified_secret = f"{prefix}.{secret[:-1]}{flipped_last}"
    wrong_secret_same_prefix = f"{prefix}.{'Z' * 43}"
    unknown_prefix = f"ag_dev_000000000.{'X' * 43}"

    bad_headers = [
        {},  # 1. Missing Authorization header
        {"Authorization": "Bearer "},  # 2. Empty Bearer token
        {"Authorization": "Bearer"},  # 2b. Bearer without token
        {"Authorization": "Basic dXNlcjpwYXNz"},  # 3. Malformed scheme
        {"Authorization": "Token " + active_raw},  # 3b. Wrong scheme
        {"Authorization": "Bearer not-a-valid-key"},  # 4. Invalid format
        {"Authorization": f"Bearer {unknown_prefix}"},  # 5. Unknown prefix
        {"Authorization": f"Bearer {wrong_secret_same_prefix}"},  # 6. Prefix-only attempt
        {"Authorization": f"Bearer {modified_secret}"},  # 13. Modified single character
        {"Authorization": f"Bearer {expired_raw}"},  # 7. Expired key
        {"Authorization": f"Bearer {revoked_raw}"},  # 8. Revoked key
        {"Authorization": f"Bearer {prefix}"},  # 15. Prefix alone without secret
        {"Authorization": f"Bearer  {active_raw}"},  # 14. Extra whitespace
        {"Authorization": f"Bearer\t{active_raw}"},  # 14b. Tab separator
        {"Authorization": f"Bearer {active_raw}.extra"},  # 14c. Extra delimiter
        # Duplicate Authorization headers (header smuggling / confusion)
        [("Authorization", f"Bearer {active_raw}"), ("Authorization", f"Bearer {unknown_prefix}")],
    ]

    for header in bad_headers:
        resp = client.get("/api/v1/agents/me", headers=header)
        assert resp.status_code == 401, (
            f"Expected 401 for {type(header).__name__}, got {resp.status_code}"
        )
        body = resp.json()
        assert body["error"]["code"] == "INVALID_API_KEY"
        assert body["error"]["message"] == "Invalid or expired API key."
        assert body["error"]["details"] == {}
        assert resp.headers.get("X-Correlation-ID")
        assert active_raw not in resp.text
        assert active_key_row.key_hash not in resp.text

    # No raw API keys, prefixes, hashes, or pepper may appear anywhere in logs.
    logs = caplog.text
    for sensitive in (
        active_raw,
        active_key_row.key_prefix,
        expired_raw,
        revoked_raw,
        active_key_row.key_hash,
        get_settings().api_key_pepper.get_secret_value(),
    ):
        assert sensitive not in logs


def test_suspended_and_revoked_agents_receive_403(
    sec_env: tuple[TestClient, list[UUID]],
) -> None:
    """Valid API keys belonging to SUSPENDED or REVOKED agents are rejected with 403."""
    client, created = sec_env
    susp_agent, _, susp_key = _provision_agent_with_key(
        status=AgentStatus.SUSPENDED,
        label="sec-susp",
    )
    rev_agent, _, rev_key = _provision_agent_with_key(
        status=AgentStatus.REVOKED,
        label="sec-rev-agent",
    )
    created.extend([susp_agent.id, rev_agent.id])

    for raw_key in (susp_key, rev_key):
        resp = client.get("/api/v1/agents/me", headers=_auth_headers(raw_key))
        assert resp.status_code == 403
        assert resp.json()["error"]["code"] == "AGENT_NOT_ACTIVE"
        assert raw_key not in resp.text


def test_multiple_candidates_sharing_prefix_authenticate_only_matching_secret(
    sec_env: tuple[TestClient, list[UUID]],
) -> None:
    """Non-unique prefixes still authenticate the exact matching HMAC candidate only."""
    client, created = sec_env
    pepper = get_settings().api_key_pepper.get_secret_value()
    gen_a = generate_api_key(AgentEnvironment.DEVELOPMENT, pepper=pepper)
    # Construct a second distinct secret sharing the exact same 16-char prefix.
    shared_prefix = gen_a.key_prefix
    raw_b = f"{shared_prefix}.{'B' * 43}"
    hash_b = compute_api_key_hash(raw_b, pepper=pepper)

    now = utc_now()
    agent_a = Agent(name=f"col-a-{uuid4().hex[:8]}", status=AgentStatus.ACTIVE.value)
    agent_b = Agent(name=f"col-b-{uuid4().hex[:8]}", status=AgentStatus.ACTIVE.value)
    key_a = AgentAPIKey(
        agent=agent_a,
        name="col-key-a",
        key_prefix=shared_prefix,
        key_hash=gen_a.key_hash,
        hash_algorithm=gen_a.hash_algorithm,
        created_at=now - timedelta(days=1),
    )
    key_b = AgentAPIKey(
        agent=agent_b,
        name="col-key-b",
        key_prefix=shared_prefix,
        key_hash=hash_b,
        hash_algorithm=gen_a.hash_algorithm,
        created_at=now - timedelta(days=1),
    )
    with get_session_factory()() as session:
        session.add_all([agent_a, agent_b, key_a, key_b])
        session.commit()
        session.refresh(agent_a)
        session.refresh(agent_b)
    created.extend([agent_a.id, agent_b.id])

    resp_a = client.get("/api/v1/agents/me", headers=_auth_headers(gen_a.raw_key))
    assert resp_a.status_code == 200
    assert resp_a.json()["id"] == str(agent_a.id)

    resp_b = client.get("/api/v1/agents/me", headers=_auth_headers(raw_b))
    assert resp_b.status_code == 200
    assert resp_b.json()["id"] == str(agent_b.id)

    wrong = client.get(
        "/api/v1/agents/me",
        headers=_auth_headers(f"{shared_prefix}.{'C' * 43}"),
    )
    assert wrong.status_code == 401
