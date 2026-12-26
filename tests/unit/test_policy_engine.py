"""Comprehensive offline unit tests for the Policy Evaluation Engine (Week 3, Step 3C)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy.dialects import postgresql

from app.core.enums import AgentEnvironment, PolicyEffect, PolicyStatus
from app.modules.policy import (
    DEFAULT_APPROVAL_TIMEOUT_MINUTES,
    DEFAULT_MAX_AUTO_APPROVE_RISK,
    PolicyRepository,
    PolicyRulesSchema,
    evaluate_policies,
    is_action_reversible,
    matches_action_type,
    rules_sha256,
    validate_action_pattern,
)
from app.modules.policy.matcher import match_policy_conditions


@dataclass
class FakePolicy:
    """Lightweight PolicyLike test double matching SQLAlchemy Policy ORM rows."""

    name: str
    action_type: str = "*"
    effect: str = PolicyEffect.ALLOW.value
    priority: int = 100
    version: int = 1
    status: str = PolicyStatus.ACTIVE.value
    rules: dict[str, Any] = field(default_factory=dict)
    id: UUID = field(default_factory=uuid4)


def _eval(
    policies: list[FakePolicy],
    *,
    action_type: str = "payment.refund",
    payload: dict[str, Any] | None = None,
    context: dict[str, Any] | None = None,
    env: AgentEnvironment = AgentEnvironment.PRODUCTION,
):
    return evaluate_policies(
        agent_environment=env,
        action_type=action_type,
        requested_payload=payload if payload is not None else {},
        context=context if context is not None else {},
        policies=policies,
    )


# ---------------------------------------------------------------------------
# 1. PolicyRulesSchema validation
# ---------------------------------------------------------------------------


def test_valid_policy_rules_schema_and_immutability() -> None:
    """Valid rules parse cleanly into a frozen, canonicalized PolicyRulesSchema."""
    rules = PolicyRulesSchema.model_validate(
        {
            "schema_version": 1,
            "allowed_environments": ["production", "staging"],
            "amount_field": "tx.amount",
            "currency_field": "tx.currency",
            "target_field": "tx.target",
            "min_amount": 10,
            "max_amount": 500.5,
            "allowed_currencies": ["USD", "EUR"],
            "allowed_targets": ["orders", "refunds"],
            "denied_targets": ["prod_ledger"],
            "required_payload_fields": ["order_id", "tx.amount"],
            "required_context_fields": ["ticket_id"],
            "require_reversibility": True,
            "sensitivity": "HIGH",
            "max_risk_score_for_auto_approve": 35,
            "approval_timeout_minutes": 45,
            "approval_reason": "Requires manager review.",
        }
    )
    assert rules.allowed_environments == (AgentEnvironment.PRODUCTION, AgentEnvironment.STAGING)
    assert rules.min_amount == Decimal("10")
    assert rules.max_amount == Decimal("500.5")
    assert rules.allowed_currencies == ("EUR", "USD")
    with pytest.raises(ValidationError):
        rules.max_amount = Decimal("999")  # type: ignore[misc]


@pytest.mark.parametrize(
    "bad_rules",
    [
        {"unknown_field": 1},
        {"schema_version": 2},
        {"schema_version": True},
        {"min_amount": -1},
        {"max_amount": -0.01},
        {"min_amount": float("nan")},
        {"max_amount": float("inf")},
        {"min_amount": True},
        {"max_amount": "100.00"},
        {"min_amount": 500, "max_amount": 100},
        {"allowed_currencies": ["usd"]},
        {"allowed_currencies": ["US"]},
        {"allowed_currencies": []},
        {"allowed_targets": ["ProdLedger"]},
        {"denied_targets": ["bad target"]},
        {"max_risk_score_for_auto_approve": -1},
        {"max_risk_score_for_auto_approve": 101},
        {"max_risk_score_for_auto_approve": True},
        {"approval_timeout_minutes": 0},
        {"approval_timeout_minutes": 10_081},
        {"approval_timeout_minutes": False},
        {"approval_reason": "x" * 501},
        {"approval_reason": "   "},
        {"amount_field": "bad..path"},
        {"required_payload_fields": ["1invalid"]},
        {"required_context_fields": ["a b"]},
        {"require_reversibility": "yes"},
    ],
)
def test_invalid_policy_rules_rejected(bad_rules: dict[str, Any]) -> None:
    """Strict PolicyRulesSchema rejects invalid, coerced, or unknown inputs."""
    with pytest.raises(ValidationError):
        PolicyRulesSchema.model_validate(bad_rules)


# ---------------------------------------------------------------------------
# 2. Action-type matching
# ---------------------------------------------------------------------------


def test_action_type_matching_valid_and_malformed() -> None:
    """Exact, dot-prefix wildcard, and global wildcard match deterministically without regex."""
    assert matches_action_type("payment.refund", "payment.refund") is True
    assert matches_action_type("payment.refund", "payment.payout") is False
    assert matches_action_type("payment.*", "payment.refund") is True
    assert matches_action_type("payment.*", "payment.payout") is True
    assert matches_action_type("payment.*", "inventory.read") is False
    assert matches_action_type("payment.*", "payments.refund") is False
    assert matches_action_type("*", "inventory.read") is True
    assert matches_action_type("*", "payment.refund") is True

    for bad in ("", "pay*", "*.refund", "payment.*.*", "**", ".*", "PAYMENT.*"):
        with pytest.raises(ValueError):
            validate_action_pattern(bad)


# ---------------------------------------------------------------------------
# 3. Condition matching
# ---------------------------------------------------------------------------


def test_condition_matching_all_supported_conditions() -> None:
    """Environment, amount, currency, targets, required fields, and reversibility all work."""
    rules = PolicyRulesSchema(
        allowed_environments=(AgentEnvironment.PRODUCTION,),
        amount_field="tx.amount",
        currency_field="tx.currency",
        target_field="tx.target",
        min_amount=Decimal("0.01"),
        max_amount=Decimal("500.00"),
        allowed_currencies=("USD",),
        allowed_targets=("orders", "refunds"),
        denied_targets=("orders",),  # denied overrides allowed!
        required_payload_fields=("tx.order_id",),
        required_context_fields=("ticket_id",),
    )
    ok = match_policy_conditions(
        effect=PolicyEffect.ALLOW,
        rules=rules,
        agent_environment=AgentEnvironment.PRODUCTION,
        action_type="payment.refund",
        requested_payload={
            "tx": {"amount": 499.99, "currency": "USD", "target": "refunds", "order_id": "o1"}
        },
        context={"ticket_id": "t1"},
    )
    assert ok.matched is True

    # Denied target overrides allowed target.
    denied_target = match_policy_conditions(
        effect=PolicyEffect.ALLOW,
        rules=rules,
        agent_environment=AgentEnvironment.PRODUCTION,
        action_type="payment.refund",
        requested_payload={
            "tx": {"amount": 10, "currency": "USD", "target": "orders", "order_id": "o1"}
        },
        context={"ticket_id": "t1"},
    )
    assert denied_target.matched is False
    assert denied_target.reason_code == "TARGET_DENIED"

    # Disallowed environment.
    bad_env = match_policy_conditions(
        effect=PolicyEffect.ALLOW,
        rules=rules,
        agent_environment=AgentEnvironment.DEVELOPMENT,
        action_type="payment.refund",
        requested_payload={
            "tx": {"amount": 10, "currency": "USD", "target": "refunds", "order_id": "o1"}
        },
        context={"ticket_id": "t1"},
    )
    assert bad_env.matched is False
    assert bad_env.reason_code == "ENVIRONMENT_NOT_ALLOWED"

    # Disallowed currency (and no silent string coercion).
    bad_curr = match_policy_conditions(
        effect=PolicyEffect.ALLOW,
        rules=rules,
        agent_environment=AgentEnvironment.PRODUCTION,
        action_type="payment.refund",
        requested_payload={
            "tx": {"amount": 10, "currency": "usd", "target": "refunds", "order_id": "o1"}
        },
        context={"ticket_id": "t1"},
    )
    assert bad_curr.matched is False
    assert bad_curr.reason_code == "CURRENCY_NOT_ALLOWED"

    # Missing required payload & context fields.
    missing_ctx = match_policy_conditions(
        effect=PolicyEffect.ALLOW,
        rules=rules,
        agent_environment=AgentEnvironment.PRODUCTION,
        action_type="payment.refund",
        requested_payload={
            "tx": {"amount": 10, "currency": "USD", "target": "refunds", "order_id": "o1"}
        },
        context={},
    )
    assert missing_ctx.matched is False
    assert missing_ctx.reason_code == "MISSING_REQUIRED_CONTEXT_FIELD"

    # Reversibility check.
    rev_rules = PolicyRulesSchema(require_reversibility=True)
    assert is_action_reversible("inventory.read") is True
    assert is_action_reversible("payment.payout") is False
    non_rev = match_policy_conditions(
        effect=PolicyEffect.ALLOW,
        rules=rev_rules,
        agent_environment=AgentEnvironment.DEVELOPMENT,
        action_type="payment.payout",
        requested_payload={},
        context={},
    )
    assert non_rev.matched is False
    assert non_rev.reason_code == "ACTION_NOT_REVERSIBLE"


def test_amount_edge_cases_decimal_zero_bool_string_and_non_finite() -> None:
    """Decimal precision, zero vs missing, and strict rejection of bool/str/NaN/Inf."""
    zero_rules = PolicyRulesSchema(min_amount=Decimal("0"), max_amount=Decimal("10.05"))
    # Zero is a valid match, NOT confused with missing.
    zero_ok = match_policy_conditions(
        effect=PolicyEffect.ALLOW,
        rules=zero_rules,
        agent_environment=AgentEnvironment.DEVELOPMENT,
        action_type="payment.refund",
        requested_payload={"amount": 0},
        context={},
    )
    assert zero_ok.matched is True

    # Missing amount produces explicit non-match.
    missing = match_policy_conditions(
        effect=PolicyEffect.ALLOW,
        rules=zero_rules,
        agent_environment=AgentEnvironment.DEVELOPMENT,
        action_type="payment.refund",
        requested_payload={},
        context={},
    )
    assert missing.matched is False
    assert missing.reason_code == "MISSING_AMOUNT_FOR_CONDITION"

    # Decimal boundary precision (10.05 matched, 10.051 exceeds).
    exact_ok = match_policy_conditions(
        effect=PolicyEffect.ALLOW,
        rules=zero_rules,
        agent_environment=AgentEnvironment.DEVELOPMENT,
        action_type="payment.refund",
        requested_payload={"amount": Decimal("10.05")},
        context={},
    )
    assert exact_ok.matched is True

    for bad_amt in (True, False, "5.00", float("nan"), float("inf"), Decimal("NaN")):
        res = match_policy_conditions(
            effect=PolicyEffect.ALLOW,
            rules=zero_rules,
            agent_environment=AgentEnvironment.DEVELOPMENT,
            action_type="payment.refund",
            requested_payload={"amount": bad_amt},
            context={},
        )
        assert res.matched is False
        assert res.reason_code == "INVALID_AMOUNT_FOR_CONDITION"


# ---------------------------------------------------------------------------
# 4. Critical conditional DENY semantics
# ---------------------------------------------------------------------------


def test_conditional_deny_does_not_deny_on_missing_data() -> None:
    """Conditional DENY matches ONLY when its conditions actually hold (missing != match)."""
    deny_high = FakePolicy(
        name="deny-large-refunds",
        action_type="payment.refund",
        effect=PolicyEffect.DENY.value,
        priority=1,
        rules={"min_amount": 500, "allowed_currencies": ["USD"]},
    )
    allow_all_refunds = FakePolicy(
        name="allow-refunds",
        action_type="payment.refund",
        effect=PolicyEffect.ALLOW.value,
        priority=50,
    )

    # Matching DENY condition -> DENY.
    res_high = _eval(
        [deny_high, allow_all_refunds],
        payload={"amount": 600, "currency": "USD"},
    )
    assert res_high.final_effect is PolicyEffect.DENY
    assert res_high.winning_policy_name == "deny-large-refunds"

    # Non-matching DENY condition -> ALLOW wins.
    res_low = _eval(
        [deny_high, allow_all_refunds],
        payload={"amount": 100, "currency": "USD"},
    )
    assert res_low.final_effect is PolicyEffect.ALLOW
    assert res_low.winning_policy_name == "allow-refunds"

    # Missing amount on a conditional DENY policy fails closed (cannot bypass amount bounds).
    res_no_amt = _eval([deny_high, allow_all_refunds], payload={"currency": "USD"})
    assert res_no_amt.final_effect is PolicyEffect.DENY
    assert res_no_amt.winning_policy_name == "deny-large-refunds"
    assert any(
        r.reason_code == "MISSING_AMOUNT_FOR_DENY_CONDITION" for r in res_no_amt.matched_policies
    )

    # Invalid amount on a conditional DENY policy also fails closed.
    res_bad_amt = _eval(
        [deny_high, allow_all_refunds], payload={"amount": "oops", "currency": "USD"}
    )
    assert res_bad_amt.final_effect is PolicyEffect.DENY
    assert any(
        r.reason_code == "INVALID_AMOUNT_FOR_DENY_CONDITION" for r in res_bad_amt.matched_policies
    )

    # Missing currency -> conditional DENY does NOT match.
    res_no_curr = _eval([deny_high, allow_all_refunds], payload={"amount": 900})
    assert res_no_curr.final_effect is PolicyEffect.ALLOW
    assert any(
        r.reason_code == "MISSING_CURRENCY_FOR_CONDITION" for r in res_no_curr.non_matched_policies
    )

    # Unconditional DENY (no conditions) ALWAYS denies.
    uncond_deny = FakePolicy(name="block-all", action_type="payment.refund", effect="DENY")
    res_uncond = _eval([uncond_deny, allow_all_refunds], payload={})
    assert res_uncond.final_effect is PolicyEffect.DENY
    assert res_uncond.matched_policies[0].reason_code == "UNCONDITIONAL_POLICY_MATCH"


# ---------------------------------------------------------------------------
# 5. Conflict resolution, tie-breaking, risk cap & approval timeout
# ---------------------------------------------------------------------------


def test_default_deny_when_no_policies_match() -> None:
    """Zero matching policies return default DENY with NULL evaluated_policy_version."""
    res = _eval([])
    assert res.final_effect is PolicyEffect.DENY
    assert res.reason_code == "NO_MATCHING_ALLOW_POLICY"
    assert res.winning_policy_id is None
    assert res.evaluated_policy_version is None
    assert res.effective_max_risk_score_for_auto_approve == DEFAULT_MAX_AUTO_APPROVE_RISK


def test_effect_precedence_overrides_priority() -> None:
    """DENY > REQUIRE_APPROVAL > ALLOW regardless of numeric priority."""
    allow = FakePolicy(name="allow", priority=1, effect="ALLOW")
    approve = FakePolicy(
        name="approve",
        priority=50,
        effect="REQUIRE_APPROVAL",
        rules={"approval_timeout_minutes": 30, "approval_reason": "Finance check"},
    )
    deny = FakePolicy(name="deny", priority=999, effect="DENY")

    res_aa = _eval([allow, approve])
    assert res_aa.final_effect is PolicyEffect.REQUIRE_APPROVAL
    assert res_aa.winning_policy_name == "approve"
    assert res_aa.approval_reason == "Finance check"
    assert res_aa.effective_approval_timeout_minutes == 30

    res_all = _eval([allow, approve, deny])
    assert res_all.final_effect is PolicyEffect.DENY
    assert res_all.winning_policy_name == "deny"


def test_tie_breaking_risk_cap_and_timeout_selection() -> None:
    """Ties break by (priority ASC, version DESC, id ASC); caps and timeouts take minimum."""
    id_low = UUID("00000000-0000-0000-0000-000000000001")
    id_high = UUID("00000000-0000-0000-0000-000000000002")

    p_high_id = FakePolicy(
        id=id_high,
        name="p-high-id",
        priority=10,
        version=2,
        effect="REQUIRE_APPROVAL",
        rules={"max_risk_score_for_auto_approve": 40, "approval_timeout_minutes": 120},
    )
    p_low_id = FakePolicy(
        id=id_low,
        name="p-low-id",
        priority=10,
        version=2,
        effect="REQUIRE_APPROVAL",
        rules={"max_risk_score_for_auto_approve": 25, "approval_timeout_minutes": 15},
    )
    p_old_ver = FakePolicy(
        name="p-old-ver",
        priority=10,
        version=1,
        effect="REQUIRE_APPROVAL",
        rules={"max_risk_score_for_auto_approve": 20},
    )

    res = _eval([p_high_id, p_old_ver, p_low_id])
    assert res.winning_policy_id == str(id_low)
    assert res.evaluated_policy_version == 2
    assert res.effective_max_risk_score_for_auto_approve == 20
    assert res.effective_approval_timeout_minutes == 15

    # Default approval timeout applies when none configured.
    no_timeout = _eval([FakePolicy(name="basic-approve", effect="REQUIRE_APPROVAL")])
    assert no_timeout.effective_approval_timeout_minutes == DEFAULT_APPROVAL_TIMEOUT_MINUTES
    assert no_timeout.snapshot["effective_approval_timeout_minutes"] == (
        DEFAULT_APPROVAL_TIMEOUT_MINUTES
    )
    assert no_timeout.snapshot["approval_reason"] == no_timeout.approval_reason
    assert no_timeout.snapshot["approval_timeout_policy_id"] is None


def test_approval_timeout_and_reason_remain_associated() -> None:
    """Timeout reason comes from the policy supplying the minimum timeout, not overall winner."""
    winner_id = UUID("00000000-0000-0000-0000-000000000010")
    shorter_id = UUID("00000000-0000-0000-0000-000000000020")

    overall_winner = FakePolicy(
        id=winner_id,
        name="broad-approval",
        priority=5,
        version=3,
        effect="REQUIRE_APPROVAL",
        rules={"approval_timeout_minutes": 120, "approval_reason": "Standard finance review"},
    )
    shorter_timeout = FakePolicy(
        id=shorter_id,
        name="urgent-window",
        priority=50,
        version=1,
        effect="REQUIRE_APPROVAL",
        rules={"approval_timeout_minutes": 15, "approval_reason": "Urgent fraud window"},
    )

    res = _eval([overall_winner, shorter_timeout])
    assert res.final_effect is PolicyEffect.REQUIRE_APPROVAL
    # Overall winning policy stays based on (priority ASC, version DESC, id ASC).
    assert res.winning_policy_id == str(winner_id)
    assert res.winning_policy_version == 3
    # Timeout and reason come from the policy supplying the minimum timeout.
    assert res.effective_approval_timeout_minutes == 15
    assert res.approval_reason == "Urgent fraud window"
    assert res.snapshot["winning_policy_id"] == str(winner_id)
    assert res.snapshot["effective_approval_timeout_minutes"] == 15
    assert res.snapshot["approval_reason"] == "Urgent fraud window"
    assert res.snapshot["approval_timeout_policy_id"] == str(shorter_id)

    # Equal minimum timeouts break deterministically by (priority ASC, version DESC, id ASC).
    eq_a = FakePolicy(
        id=UUID("00000000-0000-0000-0000-000000000001"),
        name="eq-a",
        priority=10,
        version=2,
        effect="REQUIRE_APPROVAL",
        rules={"approval_timeout_minutes": 30, "approval_reason": "Reason from eq-a"},
    )
    eq_b = FakePolicy(
        id=UUID("00000000-0000-0000-0000-000000000002"),
        name="eq-b",
        priority=10,
        version=2,
        effect="REQUIRE_APPROVAL",
        rules={"approval_timeout_minutes": 30, "approval_reason": "Reason from eq-b"},
    )
    eq_older = FakePolicy(
        id=UUID("00000000-0000-0000-0000-000000000003"),
        name="eq-older",
        priority=10,
        version=1,
        effect="REQUIRE_APPROVAL",
        rules={"approval_timeout_minutes": 30, "approval_reason": "Reason from eq-older"},
    )
    eq_res = _eval([eq_b, eq_older, eq_a])
    assert eq_res.effective_approval_timeout_minutes == 30
    assert eq_res.approval_reason == "Reason from eq-a"
    assert eq_res.snapshot["approval_timeout_policy_id"] == str(eq_a.id)

    # No matching REQUIRE_APPROVAL policy -> timeout, reason, and timeout_policy_id are all None.
    allow_only = _eval([FakePolicy(name="allow-only", effect="ALLOW")])
    assert allow_only.effective_approval_timeout_minutes is None
    assert allow_only.approval_reason is None
    assert allow_only.snapshot["effective_approval_timeout_minutes"] is None
    assert allow_only.snapshot["approval_reason"] is None
    assert allow_only.snapshot["approval_timeout_policy_id"] is None


# ---------------------------------------------------------------------------
# 6. Malformed policy handling
# ---------------------------------------------------------------------------


def test_malformed_policy_scoping_and_fail_closed() -> None:
    """Relevant or unparseable-pattern malformed policies fail closed; unrelated ones do not."""
    allow_inv = FakePolicy(name="allow-inv", action_type="inventory.read", effect="ALLOW")
    bad_refund = FakePolicy(
        name="bad-refund",
        action_type="payment.refund",
        effect="ALLOW",
        rules={"min_amount": -999, "secret_note": "DO_NOT_LEAK"},
    )
    # Unrelated malformed payment.refund policy MUST NOT block inventory.read.
    inv_res = _eval([allow_inv, bad_refund], action_type="inventory.read")
    assert inv_res.final_effect is PolicyEffect.ALLOW
    assert inv_res.winning_policy_name == "allow-inv"
    assert "DO_NOT_LEAK" not in json.dumps(inv_res.snapshot)

    # Relevant malformed payment.refund policy MUST fail closed (DENY) without leaking rules.
    pay_res = _eval([bad_refund], action_type="payment.refund")
    assert pay_res.final_effect is PolicyEffect.DENY
    assert pay_res.reason_code == "INVALID_RELEVANT_POLICY"
    assert pay_res.evaluated_policy_version is None
    assert "DO_NOT_LEAK" not in json.dumps(pay_res.snapshot)

    # Malformed global wildcard fails closed for all actions.
    bad_global = FakePolicy(name="bad-global", action_type="*", effect="ALLOW", rules={"bad": 1})
    glob_res = _eval([allow_inv, bad_global], action_type="inventory.read")
    assert glob_res.final_effect is PolicyEffect.DENY
    assert glob_res.reason_code == "INVALID_RELEVANT_POLICY"

    # Malformed action_type pattern fails closed (relevance unknown).
    bad_pattern = FakePolicy(name="bad-pat", action_type="pay*", effect="ALLOW")
    pat_res = _eval([allow_inv, bad_pattern], action_type="inventory.read")
    assert pat_res.final_effect is PolicyEffect.DENY
    assert pat_res.reason_code == "INVALID_RELEVANT_POLICY"
    assert "INVALID_ACTION_PATTERN" in pat_res.reason_codes


# ---------------------------------------------------------------------------
# 7. Deterministic snapshot, hashing & security
# ---------------------------------------------------------------------------


def test_snapshot_is_deterministic_json_serializable_and_leak_free() -> None:
    """Identical evaluations produce identical canonical snapshots and SHA-256 digests."""
    pid = UUID("11111111-1111-1111-1111-111111111111")
    policy = FakePolicy(
        id=pid,
        name="refund-allow",
        action_type="payment.*",
        effect="ALLOW",
        priority=10,
        rules={"max_amount": 100.0, "allowed_currencies": ["USD"]},
    )
    secret_payload = {"amount": 50, "currency": "USD", "note": "CONFIDENTIAL_CUSTOMER_DATA"}
    res_1 = _eval([policy], payload=secret_payload)
    res_2 = _eval([policy], payload=secret_payload)

    s1 = json.dumps(res_1.snapshot, sort_keys=True, separators=(",", ":"))
    s2 = json.dumps(res_2.snapshot, sort_keys=True, separators=(",", ":"))
    assert s1 == s2
    assert hashlib.sha256(s1.encode()).hexdigest() == hashlib.sha256(s2.encode()).hexdigest()
    assert "CONFIDENTIAL_CUSTOMER_DATA" not in s1
    assert res_1.matched_policies[0].rules_sha256 == rules_sha256(
        PolicyRulesSchema.model_validate(policy.rules)
    )
    assert res_1.snapshot["policies"][0]["rules_sha256"] == res_1.matched_policies[0].rules_sha256


def test_policy_repository_is_read_only_and_scopes_by_agent() -> None:
    """PolicyRepository exposes no writes and emits a single agent-scoped JOIN query."""
    repo = PolicyRepository()
    for write_method in ("create", "add", "update", "delete", "upsert"):
        assert not hasattr(repo, write_method)

    agent_id = uuid4()
    session = MagicMock()
    session.execute.return_value.scalars.return_value.all.return_value = []

    result = repo.list_active_policies_for_agent(session, agent_id=agent_id)
    assert result == []
    stmt = session.execute.call_args[0][0]
    compiled = str(stmt.compile(dialect=postgresql.dialect()))
    assert "JOIN agent_permissions" in compiled
    assert "agent_permissions.agent_id" in compiled
    assert "agent_permissions.is_active IS true" in compiled
    assert "policies.status" in compiled


def test_deny_policy_allowed_targets_and_precedence() -> None:
    """M-01: DENY with allowed_targets blocks targets outside the allowlist and missing targets."""
    deny_non_sandbox = FakePolicy(
        name="deny-non-sandbox",
        action_type="data.export",
        effect=PolicyEffect.DENY.value,
        priority=1,
        rules={"allowed_targets": ["sandbox"]},
    )
    allow_all = FakePolicy(
        name="allow-export",
        action_type="data.export",
        effect=PolicyEffect.ALLOW.value,
        priority=50,
    )
    require_approval = FakePolicy(
        name="approve-export",
        action_type="data.export",
        effect=PolicyEffect.REQUIRE_APPROVAL.value,
        priority=25,
    )

    # Target inside allowed_targets is exempt from the DENY policy -> ALLOW wins.
    res_sandbox = _eval(
        [deny_non_sandbox, allow_all],
        action_type="data.export",
        payload={"target": "sandbox"},
    )
    assert res_sandbox.final_effect is PolicyEffect.ALLOW
    assert res_sandbox.winning_policy_name == "allow-export"

    # Target outside allowed_targets matches DENY -> blocked despite lower-priority ALLOW.
    res_prod = _eval(
        [deny_non_sandbox, allow_all],
        action_type="data.export",
        payload={"target": "production"},
    )
    assert res_prod.final_effect is PolicyEffect.DENY
    assert res_prod.winning_policy_name == "deny-non-sandbox"

    # Missing or blank target on DENY(allowed_targets=...) fails closed to DENY.
    res_missing = _eval([deny_non_sandbox, allow_all], action_type="data.export", payload={})
    assert res_missing.final_effect is PolicyEffect.DENY
    assert any(
        r.reason_code == "MISSING_TARGET_FOR_DENY_CONDITION" for r in res_missing.matched_policies
    )
    res_blank = _eval(
        [deny_non_sandbox, allow_all],
        action_type="data.export",
        payload={"target": "   "},
    )
    assert res_blank.final_effect is PolicyEffect.DENY

    # Explicit denied_targets overrides allowed_targets on the same DENY policy.
    deny_both = FakePolicy(
        name="deny-explicit-override",
        action_type="data.export",
        effect=PolicyEffect.DENY.value,
        priority=1,
        rules={"allowed_targets": ["sandbox"], "denied_targets": ["sandbox"]},
    )
    res_override = _eval(
        [deny_both, allow_all], action_type="data.export", payload={"target": "sandbox"}
    )
    assert res_override.final_effect is PolicyEffect.DENY
    assert res_override.winning_policy_name == "deny-explicit-override"

    # Default-deny remains unchanged when only DENY exists and target is allowed.
    res_default_deny = _eval(
        [deny_non_sandbox],
        action_type="data.export",
        payload={"target": "sandbox"},
    )
    assert res_default_deny.final_effect is PolicyEffect.DENY
    assert res_default_deny.reason_code == "NO_MATCHING_ALLOW_POLICY"

    # DENY > REQUIRE_APPROVAL > ALLOW precedence remains intact.
    res_precedence = _eval(
        [deny_non_sandbox, require_approval, allow_all],
        action_type="data.export",
        payload={"target": "production"},
    )
    assert res_precedence.final_effect is PolicyEffect.DENY
    res_approval = _eval(
        [deny_non_sandbox, require_approval, allow_all],
        action_type="data.export",
        payload={"target": "sandbox"},
    )
    assert res_approval.final_effect is PolicyEffect.REQUIRE_APPROVAL
