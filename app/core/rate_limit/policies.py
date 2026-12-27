"""Centralized rate-limit policy definitions and fail-open/fail-closed matrix."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from app.core.config import Settings

RATE_LIMIT_KEY_NAMESPACE = "ag:rl:v1"


class FailMode(StrEnum):
    """Explicit behavior when Redis cannot be reached or returns an error."""

    OPEN = "open"
    CLOSED = "closed"


class RateLimitScope(StrEnum):
    """Closed set of logical rate-limit scopes (low-cardinality metric labels)."""

    AGENT_SUBMIT = "agent_submit"
    AGENT_SENSITIVE_SUBMIT = "agent_sensitive_submit"
    AGENT_READ = "agent_read"
    EXECUTION_EXECUTE = "execution_execute"
    REVIEWER_APPROVAL = "reviewer_approval"
    REVIEWER_RECOVERY = "reviewer_recovery"
    REVIEWER_RECOVERY_EXECUTE = "reviewer_recovery_execute"
    REVIEWER_VERIFY = "reviewer_verify"
    RECONCILIATION = "reconciliation"
    DIAGNOSIS_READ = "diagnosis_read"
    DASHBOARD_READ = "dashboard_read"
    DASHBOARD_AUDIT_READ = "dashboard_audit_read"
    AUTH_FAILURE_AGENT = "auth_failure_agent"
    AUTH_FAILURE_REVIEWER = "auth_failure_reviewer"


# Canonical normalized financial action namespaces (never substring matched).
FINANCIAL_ACTION_NAMESPACES: frozenset[str] = frozenset(
    {
        "payment",
        "billing",
        "refund",
        "payout",
        "invoice",
    }
)
SENSITIVE_ACTION_PREFIXES: tuple[str, ...] = tuple(
    f"{namespace}." for namespace in sorted(FINANCIAL_ACTION_NAMESPACES)
)


def is_financial_action(action_type: str | None) -> bool:
    """Return True iff ``action_type`` belongs to a canonical financial namespace."""
    if not isinstance(action_type, str):
        return False
    normalized = action_type.strip().lower()
    if "." not in normalized:
        return False
    namespace, remainder = normalized.split(".", 1)
    if not namespace or not remainder.strip():
        return False
    return namespace in FINANCIAL_ACTION_NAMESPACES


def is_sensitive_action_type(action_type: str | None) -> bool:
    """Return True for financial/high-consequence action types requiring stricter limits."""
    return is_financial_action(action_type)


@dataclass(frozen=True, slots=True)
class RateLimitPolicy:
    """Immutable fixed-window quota and outage behavior for one logical scope."""

    scope: RateLimitScope
    limit: int
    window_seconds: int
    fail_mode: FailMode
    endpoint_category: str


def build_policy(scope: RateLimitScope, settings: Settings) -> RateLimitPolicy:
    """Resolve one scope's configured fixed-window policy from trusted Settings."""
    submit_fail = (
        FailMode.CLOSED
        if settings.rate_limit_default_submit_fail_mode == "closed"
        else FailMode.OPEN
    )
    auth_failure_agent_fail = (
        FailMode.CLOSED
        if (
            settings.rate_limit_auth_failure_agent_fail_mode == "closed"
            or settings.app_env == "production"
        )
        else FailMode.OPEN
    )
    table: dict[RateLimitScope, RateLimitPolicy] = {
        RateLimitScope.AGENT_SUBMIT: RateLimitPolicy(
            scope=scope,
            limit=settings.rate_limit_agent_submit_limit,
            window_seconds=settings.rate_limit_window_seconds,
            fail_mode=submit_fail,
            endpoint_category="gateway_write",
        ),
        RateLimitScope.AGENT_SENSITIVE_SUBMIT: RateLimitPolicy(
            scope=scope,
            limit=settings.rate_limit_sensitive_submit_limit,
            window_seconds=settings.rate_limit_window_seconds,
            fail_mode=FailMode.CLOSED,
            endpoint_category="financial_write",
        ),
        RateLimitScope.AGENT_READ: RateLimitPolicy(
            scope=scope,
            limit=settings.rate_limit_agent_read_limit,
            window_seconds=settings.rate_limit_window_seconds,
            fail_mode=FailMode.OPEN,
            endpoint_category="gateway_read",
        ),
        RateLimitScope.EXECUTION_EXECUTE: RateLimitPolicy(
            scope=scope,
            limit=settings.rate_limit_execution_limit,
            window_seconds=settings.rate_limit_window_seconds,
            fail_mode=FailMode.CLOSED,
            endpoint_category="execution_write",
        ),
        # Approval mutations (especially approving future executions) fail closed on Redis outage.
        RateLimitScope.REVIEWER_APPROVAL: RateLimitPolicy(
            scope=scope,
            limit=settings.rate_limit_reviewer_approval_limit,
            window_seconds=settings.rate_limit_window_seconds,
            fail_mode=FailMode.CLOSED,
            endpoint_category="approval_write",
        ),
        # Non-side-effecting recovery decisions (RECONCILE, ESCALATE, NO_ACTION, deny, cancel)
        # stay open so operators can investigate and halt ambiguous operations during Redis outage.
        RateLimitScope.REVIEWER_RECOVERY: RateLimitPolicy(
            scope=scope,
            limit=settings.rate_limit_reviewer_recovery_limit,
            window_seconds=settings.rate_limit_window_seconds,
            fail_mode=FailMode.OPEN,
            endpoint_category="recovery_ops",
        ),
        # Executing a RETRY recovery decision can cause external side effects — MUST fail closed.
        RateLimitScope.REVIEWER_RECOVERY_EXECUTE: RateLimitPolicy(
            scope=scope,
            limit=settings.rate_limit_execution_limit,
            window_seconds=settings.rate_limit_window_seconds,
            fail_mode=FailMode.CLOSED,
            endpoint_category="recovery_execution_write",
        ),
        # Read-only provider outcome verification (lease-protected in audit_events; no writes).
        RateLimitScope.REVIEWER_VERIFY: RateLimitPolicy(
            scope=scope,
            limit=settings.rate_limit_execution_limit,
            window_seconds=settings.rate_limit_window_seconds,
            fail_mode=FailMode.OPEN,
            endpoint_category="verification_ops",
        ),
        # CRITICAL: UNKNOWN reconciliation & diagnosis MUST stay available during Redis outages.
        RateLimitScope.RECONCILIATION: RateLimitPolicy(
            scope=scope,
            limit=settings.rate_limit_reviewer_recovery_limit,
            window_seconds=settings.rate_limit_window_seconds,
            fail_mode=FailMode.OPEN,
            endpoint_category="reconciliation_ops",
        ),
        RateLimitScope.DIAGNOSIS_READ: RateLimitPolicy(
            scope=scope,
            limit=settings.rate_limit_dashboard_read_limit,
            window_seconds=settings.rate_limit_window_seconds,
            fail_mode=FailMode.OPEN,
            endpoint_category="diagnosis_read",
        ),
        RateLimitScope.DASHBOARD_READ: RateLimitPolicy(
            scope=scope,
            limit=settings.rate_limit_dashboard_read_limit,
            window_seconds=settings.rate_limit_window_seconds,
            fail_mode=FailMode.OPEN,
            endpoint_category="dashboard_read",
        ),
        RateLimitScope.DASHBOARD_AUDIT_READ: RateLimitPolicy(
            scope=scope,
            limit=settings.rate_limit_dashboard_audit_limit,
            window_seconds=settings.rate_limit_window_seconds,
            fail_mode=FailMode.OPEN,
            endpoint_category="dashboard_audit",
        ),
        RateLimitScope.AUTH_FAILURE_AGENT: RateLimitPolicy(
            scope=scope,
            limit=settings.rate_limit_auth_failure_limit,
            window_seconds=settings.rate_limit_auth_failure_window_seconds,
            fail_mode=auth_failure_agent_fail,
            endpoint_category="auth_failure",
        ),
        RateLimitScope.AUTH_FAILURE_REVIEWER: RateLimitPolicy(
            scope=scope,
            limit=settings.rate_limit_auth_failure_limit,
            window_seconds=settings.rate_limit_auth_failure_window_seconds,
            fail_mode=FailMode.CLOSED,
            endpoint_category="auth_failure",
        ),
    }
    return table[scope]
