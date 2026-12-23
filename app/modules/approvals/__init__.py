"""Human Approval Manager module (Step 3F)."""

from app.modules.approvals.dependencies import (
    AuthenticatedReviewer,
    get_authenticated_reviewer,
)

__all__ = [
    "AuthenticatedReviewer",
    "get_authenticated_reviewer",
]
