"""Deterministic Policy Evaluation Engine with deny-overrides conflict resolution."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol
from uuid import UUID

from pydantic import ValidationError

from app.core.enums import AgentEnvironment, PolicyEffect
from app.modules.policy.matcher import (
    match_policy_conditions,
    matches_action_type,
    validate_action_pattern,
)
from app.modules.policy.schemas import PolicyRulesSchema, rules_sha256

# Shared default until Step 3D Risk Assessment Engine centralizes thresholds in Settings.
DEFAULT_RISK_HIGH_THRESHOLD = 50
DEFAULT_MAX_AUTO_APPROVE_RISK = DEFAULT_RISK_HIGH_THRESHOLD - 1  # 49
DEFAULT_APPROVAL_TIMEOUT_MINUTES = 60


class PolicyLike(Protocol):
    """Minimal structural interface satisfied by SQLAlchemy Policy ORM rows and test doubles."""

    id: UUID
    name: str
    version: int
    action_type: str
    effect: str
    priority: int
    status: str
    rules: dict[str, Any]


@dataclass(frozen=True, slots=True)
class PolicyMatchRecord:
    """Deterministic per-policy evaluation record (never contains raw secrets or full rules)."""

    policy_id: str
    name: str
    version: int
    priority: int
    action_type: str
    effect: str
    rules_sha256: str | None
    matched: bool
    reason_code: str
    reason: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_snapshot_dict(self) -> dict[str, Any]:
        """Serialize into a deterministic, JSON-serializable snapshot entry."""
        return {
            "policy_id": self.policy_id,
            "name": self.name,
            "version": self.version,
            "priority": self.priority,
            "action_type": self.action_type,
            "effect": self.effect,
            "rules_sha256": self.rules_sha256,
            "matched": self.matched,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "details": dict(sorted(self.details.items())),
        }


@dataclass(frozen=True, slots=True)
class PolicyEvaluationResult:
    """Structured deterministic outcome of evaluating policies for one action."""

    final_effect: PolicyEffect
    reason_code: str
    explanation: str
    winning_policy_id: str | None
    winning_policy_name: str | None
    winning_policy_version: int | None
    evaluated_policy_version: int | None
    effective_max_risk_score_for_auto_approve: int
    effective_approval_timeout_minutes: int | None
    approval_reason: str | None
    matched_policies: tuple[PolicyMatchRecord, ...]
    non_matched_policies: tuple[PolicyMatchRecord, ...]
    invalid_policies: tuple[PolicyMatchRecord, ...]
    snapshot: dict[str, Any]

    @property
    def reason_codes(self) -> tuple[str, ...]:
        """Return sorted unique stable reason codes including outcome and any invalid rules."""
        codes = {self.reason_code}
        for rec in self.invalid_policies:
            codes.add(rec.reason_code)
        return tuple(sorted(codes))


def _sort_key(policy: PolicyLike) -> tuple[int, int, str]:
    """Deterministic tie-breaking key: priority ASC, version DESC, policy ID ASC."""
    return (policy.priority, -policy.version, str(policy.id))


def _build_snapshot(
    *,
    final_effect: PolicyEffect,
    reason_code: str,
    winning_policy_id: str | None,
    winning_policy_version: int | None,
    effective_risk_cap: int,
    effective_timeout: int | None,
    approval_reason: str | None,
    approval_timeout_policy_id: str | None,
    records: Sequence[PolicyMatchRecord],
) -> dict[str, Any]:
    """Build a deterministic, timestamp-free, JSON-serializable evaluation snapshot."""
    ordered_records = sorted(
        records,
        key=lambda r: (r.priority, -r.version, r.policy_id),
    )
    return {
        "snapshot_version": 1,
        "final_effect": final_effect.value,
        "reason_code": reason_code,
        "winning_policy_id": winning_policy_id,
        "winning_policy_version": winning_policy_version,
        "effective_max_risk_score_for_auto_approve": effective_risk_cap,
        "effective_approval_timeout_minutes": effective_timeout,
        "approval_reason": approval_reason,
        "approval_timeout_policy_id": approval_timeout_policy_id,
        "evaluated_policy_count": len(ordered_records),
        "policies": [record.to_snapshot_dict() for record in ordered_records],
    }


def evaluate_policies(
    *,
    agent_environment: AgentEnvironment | str,
    action_type: str,
    requested_payload: dict[str, Any],
    context: dict[str, Any],
    policies: Sequence[PolicyLike],
    default_max_auto_approve_risk: int = DEFAULT_MAX_AUTO_APPROVE_RISK,
    default_approval_timeout_minutes: int = DEFAULT_APPROVAL_TIMEOUT_MINUTES,
) -> PolicyEvaluationResult:
    """Evaluate active assigned policies deterministically with deny-overrides semantics.

    Rules:
    - Malformed action_type pattern on any policy fails closed (relevance unknown).
    - Malformed rules on an IRRELEVANT policy do not block unrelated actions.
    - Malformed rules or effect on a RELEVANT policy fail closed (DENY).
    - Zero matching policies -> default DENY (NO_MATCHING_ALLOW_POLICY).
    - Effect precedence: DENY > REQUIRE_APPROVAL > ALLOW (overrides priority).
    - Tie-breaking within winning effect: (priority ASC, version DESC, id ASC).
    """
    env = (
        agent_environment
        if isinstance(agent_environment, AgentEnvironment)
        else AgentEnvironment(agent_environment)
    )
    ordered_policies = sorted(policies, key=_sort_key)

    matched_by_effect: dict[PolicyEffect, list[tuple[PolicyLike, PolicyRulesSchema, str]]] = {
        PolicyEffect.DENY: [],
        PolicyEffect.REQUIRE_APPROVAL: [],
        PolicyEffect.ALLOW: [],
    }
    matched_records: list[PolicyMatchRecord] = []
    non_matched_records: list[PolicyMatchRecord] = []
    invalid_records: list[PolicyMatchRecord] = []

    for policy in ordered_policies:
        pid = str(policy.id)
        try:
            validate_action_pattern(policy.action_type)
        except ValueError:
            rec = PolicyMatchRecord(
                policy_id=pid,
                name=policy.name,
                version=policy.version,
                priority=policy.priority,
                action_type="<invalid>",
                effect=str(policy.effect),
                rules_sha256=None,
                matched=False,
                reason_code="INVALID_ACTION_PATTERN",
                reason="Policy action_type pattern is malformed; failing closed.",
            )
            invalid_records.append(rec)
            continue

        if not matches_action_type(policy.action_type, action_type):
            non_matched_records.append(
                PolicyMatchRecord(
                    policy_id=pid,
                    name=policy.name,
                    version=policy.version,
                    priority=policy.priority,
                    action_type=policy.action_type,
                    effect=str(policy.effect),
                    rules_sha256=None,
                    matched=False,
                    reason_code="ACTION_TYPE_MISMATCH",
                    reason="Policy action_type pattern does not apply to this action.",
                )
            )
            continue

        # Policy IS relevant: validate effect and rules strictly (fail closed on error).
        try:
            effect = PolicyEffect(policy.effect)
        except ValueError:
            invalid_records.append(
                PolicyMatchRecord(
                    policy_id=pid,
                    name=policy.name,
                    version=policy.version,
                    priority=policy.priority,
                    action_type=policy.action_type,
                    effect="<invalid>",
                    rules_sha256=None,
                    matched=False,
                    reason_code="INVALID_RELEVANT_POLICY",
                    reason="Relevant policy has an invalid effect value; failing closed.",
                )
            )
            continue

        if not isinstance(policy.rules, dict):
            invalid_records.append(
                PolicyMatchRecord(
                    policy_id=pid,
                    name=policy.name,
                    version=policy.version,
                    priority=policy.priority,
                    action_type=policy.action_type,
                    effect=effect.value,
                    rules_sha256=None,
                    matched=False,
                    reason_code="INVALID_RELEVANT_POLICY",
                    reason="Relevant policy rules must be a JSON object; failing closed.",
                )
            )
            continue

        try:
            validated_rules = PolicyRulesSchema.model_validate(policy.rules)
        except ValidationError:
            invalid_records.append(
                PolicyMatchRecord(
                    policy_id=pid,
                    name=policy.name,
                    version=policy.version,
                    priority=policy.priority,
                    action_type=policy.action_type,
                    effect=effect.value,
                    rules_sha256=None,
                    matched=False,
                    reason_code="INVALID_RELEVANT_POLICY",
                    reason="Relevant policy rules failed schema validation; failing closed.",
                )
            )
            continue

        digest = rules_sha256(validated_rules)
        cond_result = match_policy_conditions(
            effect=effect,
            rules=validated_rules,
            agent_environment=env,
            action_type=action_type,
            requested_payload=requested_payload,
            context=context,
        )
        record = PolicyMatchRecord(
            policy_id=pid,
            name=policy.name,
            version=policy.version,
            priority=policy.priority,
            action_type=policy.action_type,
            effect=effect.value,
            rules_sha256=digest,
            matched=cond_result.matched,
            reason_code=cond_result.reason_code,
            reason=cond_result.reason,
            details=cond_result.details,
        )
        if cond_result.matched:
            matched_records.append(record)
            matched_by_effect[effect].append((policy, validated_rules, digest))
        else:
            non_matched_records.append(record)

    all_records = [*matched_records, *non_matched_records, *invalid_records]

    # Fail closed if any relevant policy (or pattern of unknown relevance) is malformed.
    if invalid_records:
        snapshot = _build_snapshot(
            final_effect=PolicyEffect.DENY,
            reason_code="INVALID_RELEVANT_POLICY",
            winning_policy_id=None,
            winning_policy_version=None,
            effective_risk_cap=default_max_auto_approve_risk,
            effective_timeout=None,
            approval_reason=None,
            approval_timeout_policy_id=None,
            records=all_records,
        )
        return PolicyEvaluationResult(
            final_effect=PolicyEffect.DENY,
            reason_code="INVALID_RELEVANT_POLICY",
            explanation=(
                "Action denied because one or more relevant policies have invalid configuration."
            ),
            winning_policy_id=None,
            winning_policy_name=None,
            winning_policy_version=None,
            evaluated_policy_version=None,
            effective_max_risk_score_for_auto_approve=default_max_auto_approve_risk,
            effective_approval_timeout_minutes=None,
            approval_reason=None,
            matched_policies=tuple(matched_records),
            non_matched_policies=tuple(non_matched_records),
            invalid_policies=tuple(invalid_records),
            snapshot=snapshot,
        )

    # Compute strictest applicable risk cap across matching ALLOW and REQUIRE_APPROVAL policies.
    risk_caps = [
        rules.max_risk_score_for_auto_approve
        for eff in (PolicyEffect.ALLOW, PolicyEffect.REQUIRE_APPROVAL)
        for _, rules, _ in matched_by_effect[eff]
        if rules.max_risk_score_for_auto_approve is not None
    ]
    effective_risk_cap = min(risk_caps) if risk_caps else default_max_auto_approve_risk

    # Exact deny-overrides precedence: DENY > REQUIRE_APPROVAL > ALLOW.
    approval_timeout_policy_id: str | None = None
    if matched_by_effect[PolicyEffect.DENY]:
        winner, _, _ = sorted(
            matched_by_effect[PolicyEffect.DENY], key=lambda item: _sort_key(item[0])
        )[0]
        final_effect = PolicyEffect.DENY
        reason_code = "MATCHED_DENY_POLICY"
        explanation = f"Action denied by policy '{winner.name}' (v{winner.version})."
        effective_timeout = None
        approval_reason = None
    elif matched_by_effect[PolicyEffect.REQUIRE_APPROVAL]:
        approval_matches = sorted(
            matched_by_effect[PolicyEffect.REQUIRE_APPROVAL],
            key=lambda item: _sort_key(item[0]),
        )
        winner, winner_rules, _ = approval_matches[0]
        final_effect = PolicyEffect.REQUIRE_APPROVAL
        reason_code = "MATCHED_REQUIRE_APPROVAL_POLICY"
        with_timeout = [
            item for item in approval_matches if item[1].approval_timeout_minutes is not None
        ]
        if with_timeout:
            # Select the policy supplying the minimum timeout; break equal-timeout ties by
            # (priority ASC, version DESC, policy ID ASC).
            timeout_policy, timeout_rules, _ = sorted(
                with_timeout,
                key=lambda item: (item[1].approval_timeout_minutes, *_sort_key(item[0])),
            )[0]
            effective_timeout = timeout_rules.approval_timeout_minutes
            approval_timeout_policy_id = str(timeout_policy.id)
            approval_reason = timeout_rules.approval_reason or (
                f"Human approval required by policy '{timeout_policy.name}' "
                f"(v{timeout_policy.version})."
            )
        else:
            effective_timeout = default_approval_timeout_minutes
            approval_reason = winner_rules.approval_reason or (
                f"Human approval required by policy '{winner.name}' (v{winner.version})."
            )
        explanation = approval_reason
    elif matched_by_effect[PolicyEffect.ALLOW]:
        winner, _, _ = sorted(
            matched_by_effect[PolicyEffect.ALLOW],
            key=lambda item: _sort_key(item[0]),
        )[0]
        final_effect = PolicyEffect.ALLOW
        reason_code = "MATCHED_ALLOW_POLICY"
        explanation = f"Action allowed by policy '{winner.name}' (v{winner.version})."
        effective_timeout = None
        approval_reason = None
    else:
        snapshot = _build_snapshot(
            final_effect=PolicyEffect.DENY,
            reason_code="NO_MATCHING_ALLOW_POLICY",
            winning_policy_id=None,
            winning_policy_version=None,
            effective_risk_cap=default_max_auto_approve_risk,
            effective_timeout=None,
            approval_reason=None,
            approval_timeout_policy_id=None,
            records=all_records,
        )
        return PolicyEvaluationResult(
            final_effect=PolicyEffect.DENY,
            reason_code="NO_MATCHING_ALLOW_POLICY",
            explanation="Action denied by default because no matching ALLOW policy applied.",
            winning_policy_id=None,
            winning_policy_name=None,
            winning_policy_version=None,
            evaluated_policy_version=None,
            effective_max_risk_score_for_auto_approve=default_max_auto_approve_risk,
            effective_approval_timeout_minutes=None,
            approval_reason=None,
            matched_policies=(),
            non_matched_policies=tuple(non_matched_records),
            invalid_policies=(),
            snapshot=snapshot,
        )

    winner_id = str(winner.id)
    snapshot = _build_snapshot(
        final_effect=final_effect,
        reason_code=reason_code,
        winning_policy_id=winner_id,
        winning_policy_version=winner.version,
        effective_risk_cap=effective_risk_cap,
        effective_timeout=effective_timeout,
        approval_reason=approval_reason,
        approval_timeout_policy_id=approval_timeout_policy_id,
        records=all_records,
    )
    return PolicyEvaluationResult(
        final_effect=final_effect,
        reason_code=reason_code,
        explanation=explanation,
        winning_policy_id=winner_id,
        winning_policy_name=winner.name,
        winning_policy_version=winner.version,
        evaluated_policy_version=winner.version,
        effective_max_risk_score_for_auto_approve=effective_risk_cap,
        effective_approval_timeout_minutes=effective_timeout,
        approval_reason=approval_reason,
        matched_policies=tuple(matched_records),
        non_matched_policies=tuple(non_matched_records),
        invalid_policies=(),
        snapshot=snapshot,
    )
