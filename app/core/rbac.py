"""Deterministic Role-Based Access Control (RBAC) for human reviewers and operators.

Invariants:
- RBAC governs who may invoke reviewer/operator endpoints.
- RBAC NEVER bypasses Policy ``DENY``, risk thresholds, adapter capability flags,
  or human-approval requirements.
- Unknown, missing, or empty roles fail closed.
"""

from __future__ import annotations

from enum import StrEnum


class ReviewerRole(StrEnum):
    """Closed set of supported human/operator RBAC roles."""

    VIEWER = "viewer"
    REVIEWER = "reviewer"
    OPERATOR = "operator"
    ADMIN = "admin"


class Permission(StrEnum):
    """Fine-grained server-side permissions mapped deterministically from roles."""

    DASHBOARD_READ = "dashboard:read"
    AUDIT_READ = "audit:read"
    APPROVAL_READ = "approval:read"
    APPROVAL_DECIDE = "approval:decide"
    APPROVAL_EXPIRE = "approval:expire"
    EXECUTION_OPERATE = "execution:operate"
    DIAGNOSIS_READ = "diagnosis:read"
    RECOVERY_READ = "recovery:read"
    RECOVERY_DECIDE = "recovery:decide"
    RECOVERY_EXECUTE = "recovery:execute"
    SECURITY_CONFIG_MANAGE = "security:config:manage"


_VIEWER_PERMISSIONS: frozenset[Permission] = frozenset(
    {
        Permission.DASHBOARD_READ,
        Permission.AUDIT_READ,
        Permission.APPROVAL_READ,
        Permission.DIAGNOSIS_READ,
        Permission.RECOVERY_READ,
    }
)

ROLE_PERMISSIONS: dict[ReviewerRole, frozenset[Permission]] = {
    ReviewerRole.VIEWER: _VIEWER_PERMISSIONS,
    ReviewerRole.REVIEWER: _VIEWER_PERMISSIONS
    | frozenset(
        {
            Permission.APPROVAL_DECIDE,
            Permission.RECOVERY_DECIDE,
        }
    ),
    ReviewerRole.OPERATOR: _VIEWER_PERMISSIONS
    | frozenset(
        {
            Permission.APPROVAL_DECIDE,
            Permission.APPROVAL_EXPIRE,
            Permission.EXECUTION_OPERATE,
            Permission.RECOVERY_DECIDE,
            Permission.RECOVERY_EXECUTE,
        }
    ),
    ReviewerRole.ADMIN: frozenset(Permission),
}


def parse_roles(raw_claim: object) -> frozenset[ReviewerRole] | None:
    """Strictly parse a JWT role claim into valid ReviewerRole values.

    Returns ``None`` (fail closed) if the claim is missing, empty, has a wrong type,
    or contains any unrecognized/invalid role string.
    """
    if isinstance(raw_claim, str):
        items: list[object] = [raw_claim]
    elif isinstance(raw_claim, list):
        items = raw_claim
    else:
        return None

    if not items:
        return None

    parsed: set[ReviewerRole] = set()
    for item in items:
        if not isinstance(item, str):
            return None
        normalized = item.strip().lower()
        try:
            parsed.add(ReviewerRole(normalized))
        except ValueError:
            return None

    return frozenset(parsed) if parsed else None


def has_permission(roles: frozenset[ReviewerRole], permission: Permission) -> bool:
    """Return True iff at least one verified role grants ``permission``."""
    return any(permission in ROLE_PERMISSIONS.get(role, frozenset()) for role in roles)
