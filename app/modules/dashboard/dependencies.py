"""Dashboard authentication & RBAC dependencies (isolated from Agent API keys).

Delegates to ``app.modules.approvals.dependencies`` so ``REVIEWER_AUTH_MODE``
(``legacy_shared_key`` / ``hybrid`` / ``oidc``) and server-side RBAC apply uniformly.
Agent Bearer API keys are NEVER accepted on dashboard endpoints.
"""

from app.core.rbac import Permission
from app.modules.approvals.dependencies import (
    AuthenticatedReviewer,
    get_authenticated_reviewer,
    require_permission,
)

require_dashboard_reviewer = require_permission(Permission.DASHBOARD_READ)
require_audit_reader = require_permission(Permission.AUDIT_READ)

__all__ = [
    "AuthenticatedReviewer",
    "get_authenticated_reviewer",
    "require_audit_reader",
    "require_dashboard_reviewer",
]
