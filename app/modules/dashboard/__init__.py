"""Administrative Dashboard backend API module (Week 6 Step 6C — read-only)."""

from app.modules.dashboard.repository import DashboardRepository
from app.modules.dashboard.router import router
from app.modules.dashboard.service import DashboardService

__all__ = [
    "DashboardRepository",
    "DashboardService",
    "router",
]
