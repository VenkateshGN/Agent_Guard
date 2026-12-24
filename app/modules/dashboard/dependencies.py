"""Dashboard authentication dependency (strictly isolated reviewer-only auth).

MVP limitation: relies on shared server-side ``REVIEWER_API_KEY`` with caller-asserted
``X-Reviewer-ID``. Production deployments should migrate to OIDC/JWT + RBAC.
Agent Bearer credentials are NEVER accepted on dashboard endpoints.
"""

from app.modules.approvals.dependencies import (
    AuthenticatedReviewer,
    get_authenticated_reviewer,
)

require_dashboard_reviewer = get_authenticated_reviewer

__all__ = [
    "AuthenticatedReviewer",
    "require_dashboard_reviewer",
]
