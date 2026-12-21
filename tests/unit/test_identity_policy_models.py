"""Offline unit tests for Step 1B Identity & Policy ORM models and metadata."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import CheckConstraint, DateTime, UniqueConstraint, Uuid, inspect
from sqlalchemy.dialects import postgresql
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.schema import CreateIndex, CreateTable

from app.db.base import Base
from app.db.models import Agent, AgentAPIKey, AgentPermission, Policy


def _unique_constraint_columns(table_name: str) -> set[tuple[str, ...]]:
    table = Base.metadata.tables[table_name]
    return {
        tuple(col.name for col in constraint.columns)
        for constraint in table.constraints
        if isinstance(constraint, UniqueConstraint)
    }


def _check_constraint_names(table_name: str) -> set[str]:
    table = Base.metadata.tables[table_name]
    return {
        constraint.name
        for constraint in table.constraints
        if isinstance(constraint, CheckConstraint) and constraint.name is not None
    }


def _compile_pg_ddl(table_name: str) -> str:
    table = Base.metadata.tables[table_name]
    dialect = postgresql.dialect()
    parts = [str(CreateTable(table).compile(dialect=dialect))]
    for index in sorted(table.indexes, key=lambda idx: idx.name or ""):
        parts.append(str(CreateIndex(index).compile(dialect=dialect)))
    return "\n".join(parts)


def test_step_1b_models_registered_and_no_models_py_conflict() -> None:
    """The 4 Step 1B identity/policy tables are registered with no conflicting models.py."""
    assert {
        "agents",
        "agent_api_keys",
        "policies",
        "agent_permissions",
    }.issubset(Base.metadata.tables)
    models_py = Path(__file__).resolve().parents[2] / "app" / "db" / "models.py"
    assert not models_py.exists()


def test_all_models_use_uuid_primary_keys() -> None:
    """All four ORM tables define a single UUID primary key column named `id`."""
    for model in (Agent, AgentAPIKey, Policy, AgentPermission):
        pk_cols = list(model.__table__.primary_key.columns)
        assert len(pk_cols) == 1
        assert pk_cols[0].name == "id"
        assert isinstance(pk_cols[0].type, Uuid)
        assert pk_cols[0].type.as_uuid is True


def test_all_timestamp_columns_are_timezone_aware_utc() -> None:
    """Every datetime column across Step 1B models uses timezone-aware DateTime."""
    expected_columns = {
        "agents": {"created_at", "updated_at"},
        "agent_api_keys": {"created_at", "expires_at", "revoked_at", "last_used_at"},
        "policies": {"created_at", "updated_at"},
        "agent_permissions": {"created_at", "updated_at"},
    }
    for table_name, column_names in expected_columns.items():
        table = Base.metadata.tables[table_name]
        for col_name in column_names:
            col = table.c[col_name]
            assert isinstance(col.type, DateTime)
            assert col.type.timezone is True, f"{table_name}.{col_name} must be timezone-aware"
        assert table.c["created_at"].server_default is not None


def test_foreign_keys_and_delete_behaviors() -> None:
    """Foreign keys enforce CASCADE for agent-owned rows and RESTRICT for assigned policies."""
    api_key_fks = {fk.target_fullname: fk.ondelete for fk in AgentAPIKey.__table__.foreign_keys}
    assert api_key_fks == {"agents.id": "CASCADE"}

    perm_fks = {fk.target_fullname: fk.ondelete for fk in AgentPermission.__table__.foreign_keys}
    assert perm_fks == {
        "agents.id": "CASCADE",
        "policies.id": "RESTRICT",
    }


def test_unique_constraints() -> None:
    """Unique constraints prevent duplicate agent names, key hashes, policy versions, and links."""
    assert ("name",) in _unique_constraint_columns("agents")
    assert ("key_hash",) in _unique_constraint_columns("agent_api_keys")
    assert ("name", "version") in _unique_constraint_columns("policies")
    assert ("agent_id", "policy_id") in _unique_constraint_columns("agent_permissions")


def test_check_constraints() -> None:
    """Database CHECK constraints validate states, versions, priorities, and API key invariants."""
    assert {
        "ck_agents_environment_valid",
        "ck_agents_status_valid",
    }.issubset(_check_constraint_names("agents"))

    assert {
        "ck_agent_api_keys_hash_algorithm_valid",
        "ck_agent_api_keys_key_prefix_min_length",
        "ck_agent_api_keys_key_hash_min_length",
        "ck_agent_api_keys_expires_after_created",
        "ck_agent_api_keys_revoked_after_created",
    }.issubset(_check_constraint_names("agent_api_keys"))

    assert {
        "ck_policies_version_positive",
        "ck_policies_priority_non_negative",
        "ck_policies_effect_valid",
        "ck_policies_status_valid",
    }.issubset(_check_constraint_names("policies"))


def test_jsonb_columns_and_gin_index() -> None:
    """JSONB columns use callable dict factories (no shared mutable default) and GIN indexing."""
    metadata_col = Agent.__table__.c["metadata"]
    rules_col = Policy.__table__.c["rules"]
    assert isinstance(metadata_col.type, JSONB)
    assert isinstance(rules_col.type, JSONB)
    assert metadata_col.default is not None and metadata_col.default.is_callable
    assert rules_col.default is not None and rules_col.default.is_callable
    # Calling the factory twice must return distinct empty dicts (never a shared mutable object).
    first_meta, second_meta = metadata_col.default.arg(None), metadata_col.default.arg(None)
    first_rules, second_rules = rules_col.default.arg(None), rules_col.default.arg(None)
    assert first_meta == {} and second_meta == {} and first_meta is not second_meta
    assert first_rules == {} and second_rules == {} and first_rules is not second_rules

    policy_indexes = {idx.name: idx for idx in Policy.__table__.indexes}
    assert "ix_policies_rules_gin" in policy_indexes
    gin_index = policy_indexes["ix_policies_rules_gin"]
    assert gin_index.dialect_options["postgresql"]["using"] == "gin"


def test_relationships_and_cascades_match_db_constraints() -> None:
    """ORM cascades and passive_deletes align with PostgreSQL ON DELETE rules."""
    agent_rels = inspect(Agent).relationships
    key_rels = inspect(AgentAPIKey).relationships
    policy_rels = inspect(Policy).relationships
    perm_rels = inspect(AgentPermission).relationships

    assert agent_rels["api_keys"].back_populates == "agent"
    assert key_rels["agent"].back_populates == "api_keys"
    assert agent_rels["permissions"].back_populates == "agent"
    assert perm_rels["agent"].back_populates == "permissions"
    assert policy_rels["agent_permissions"].back_populates == "policy"
    assert perm_rels["policy"].back_populates == "agent_permissions"

    assert agent_rels["api_keys"].cascade.delete is True
    assert agent_rels["api_keys"].cascade.delete_orphan is True
    assert agent_rels["api_keys"].passive_deletes is True

    assert agent_rels["permissions"].cascade.delete is True
    assert agent_rels["permissions"].cascade.delete_orphan is True
    assert agent_rels["permissions"].passive_deletes is True

    # Policy deletes must delegate to PostgreSQL ON DELETE RESTRICT rather than nullifying FKs.
    assert policy_rels["agent_permissions"].cascade.delete is False
    assert policy_rels["agent_permissions"].passive_deletes is True


def test_api_key_state_helpers_identify_revoked_and_expired_keys() -> None:
    """AgentAPIKey helper methods identify active, revoked, and expired credentials accurately."""
    now = datetime.now(UTC)
    digest = "a" * 64

    active_key = AgentAPIKey(
        name="active",
        key_prefix="ag_live_1234",
        key_hash=digest,
        expires_at=now + timedelta(days=30),
    )
    assert active_key.is_revoked is False
    assert active_key.is_expired(at=now) is False
    assert active_key.is_active(at=now) is True

    expired_key = AgentAPIKey(
        name="expired",
        key_prefix="ag_live_5678",
        key_hash="b" * 64,
        expires_at=now - timedelta(seconds=1),
    )
    assert expired_key.is_expired(at=now) is True
    assert expired_key.is_active(at=now) is False

    revoked_key = AgentAPIKey(
        name="revoked",
        key_prefix="ag_live_9999",
        key_hash="c" * 64,
        revoked_at=now,
    )
    assert revoked_key.is_revoked is True
    assert revoked_key.is_active(at=now) is False


def test_postgresql_ddl_compiles_cleanly() -> None:
    """All four tables and indexes compile cleanly to PostgreSQL DDL."""
    agents_ddl = _compile_pg_ddl("agents")
    keys_ddl = _compile_pg_ddl("agent_api_keys")
    policies_ddl = _compile_pg_ddl("policies")
    perms_ddl = _compile_pg_ddl("agent_permissions")

    assert "JSONB" in agents_ddl
    assert "ON DELETE CASCADE" in keys_ddl
    assert "hash_algorithm IN ('hmac-sha256', 'hmac-sha512')" in keys_ddl
    assert "char_length(key_hash) >= 64" in keys_ddl
    assert "USING gin (rules)" in policies_ddl
    assert "ON DELETE RESTRICT" in perms_ddl
    assert "UNIQUE (agent_id, policy_id)" in perms_ddl
