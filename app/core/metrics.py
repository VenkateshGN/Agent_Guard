"""Centralized Prometheus-compatible metrics with strict bounded-cardinality labels.

Never label metrics with raw user IDs, action IDs, execution IDs, tokens, or idempotency keys.
"""

from __future__ import annotations

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)

REGISTRY = CollectorRegistry(auto_describe=True)

_RISK_BUCKETS = (0, 10, 25, 40, 50, 65, 80, 90, 100)
_DURATION_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0)

# --- API metrics ---
HTTP_REQUESTS_TOTAL = Counter(
    "agentguard_http_requests_total",
    "Total HTTP requests handled by AgentGuard API.",
    labelnames=("method", "route", "status_class"),
    registry=REGISTRY,
)
HTTP_REQUEST_DURATION_SECONDS = Histogram(
    "agentguard_http_request_duration_seconds",
    "HTTP request duration in seconds.",
    labelnames=("method", "route"),
    buckets=_DURATION_BUCKETS,
    registry=REGISTRY,
)
AUTH_FAILURES_TOTAL = Counter(
    "agentguard_auth_failures_total",
    "Authentication failures by principal type.",
    labelnames=("principal_type",),
    registry=REGISTRY,
)
RATE_LIMIT_REJECTIONS_TOTAL = Counter(
    "agentguard_rate_limit_rejections_total",
    "Distributed rate limit rejections by logical scope.",
    labelnames=("scope", "reason"),
    registry=REGISTRY,
)
DEPENDENCY_HEALTH = Gauge(
    "agentguard_dependency_up",
    "Dependency reachability (1=up, 0=down).",
    labelnames=("dependency",),
    registry=REGISTRY,
)

# --- Safety, evaluation & execution metrics ---
ACTION_SUBMISSIONS_TOTAL = Counter(
    "agentguard_action_submissions_total",
    "Submitted agent actions by normalized outcome.",
    labelnames=("outcome",),
    registry=REGISTRY,
)
RISK_SCORE_HISTOGRAM = Histogram(
    "agentguard_risk_score",
    "Risk score distribution across bounded buckets.",
    buckets=_RISK_BUCKETS,
    registry=REGISTRY,
)
EXECUTION_OUTCOMES_TOTAL = Counter(
    "agentguard_execution_outcomes_total",
    "Execution outcomes by final state.",
    labelnames=("status",),
    registry=REGISTRY,
)
VERIFICATION_FAILURES_TOTAL = Counter(
    "agentguard_verification_failures_total",
    "Post-execution verification discrepancies or failures.",
    labelnames=("outcome",),
    registry=REGISTRY,
)
RECONCILIATION_OUTCOMES_TOTAL = Counter(
    "agentguard_reconciliation_outcomes_total",
    "Reconciliation outcomes by category.",
    labelnames=("outcome",),
    registry=REGISTRY,
)

# --- Recovery metrics ---
RECOVERY_DECISIONS_TOTAL = Counter(
    "agentguard_recovery_decisions_total",
    "Recovery decisions by strategy.",
    labelnames=("strategy",),
    registry=REGISTRY,
)
RECOVERY_AUTH_FAILURES_TOTAL = Counter(
    "agentguard_recovery_auth_failures_total",
    "Recovery authorization rejections.",
    registry=REGISTRY,
)

# --- Worker metrics ---
WORKER_JOBS_TOTAL = Counter(
    "agentguard_worker_jobs_total",
    "Background worker job outcomes by job_type and status.",
    labelnames=("job_type", "outcome"),
    registry=REGISTRY,
)
WORKER_JOB_DURATION_SECONDS = Histogram(
    "agentguard_worker_job_duration_seconds",
    "Background worker job processing duration in seconds.",
    labelnames=("job_type",),
    buckets=_DURATION_BUCKETS,
    registry=REGISTRY,
)
WORKER_EXPIRED_LEASES_TOTAL = Counter(
    "agentguard_worker_expired_leases_total",
    "Expired worker leases reclaimed or exhausted.",
    labelnames=("resolution",),
    registry=REGISTRY,
)
WORKER_HEARTBEAT_TIMESTAMP = Gauge(
    "agentguard_worker_heartbeat_unix_seconds",
    "Unix timestamp of the latest worker heartbeat.",
    registry=REGISTRY,
)
WORKER_JOB_QUEUE_DEPTH = Gauge(
    "agentguard_worker_jobs_by_status",
    "Current durable background_jobs count by status.",
    labelnames=("status",),
    registry=REGISTRY,
)

_ALLOWED_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"})


def normalize_status_class(status_code: int) -> str:
    if 100 <= status_code < 600:
        return f"{status_code // 100}xx"
    return "other"


def record_http_request(
    *, method: str, route: str, status_code: int, duration_seconds: float
) -> None:
    """Record API request metrics with strict bounded labels (never raw path params)."""
    safe_method = method.upper() if method.upper() in _ALLOWED_HTTP_METHODS else "OTHER"
    safe_route = route if route.startswith("/") and len(route) <= 80 else "unmatched"
    HTTP_REQUESTS_TOTAL.labels(
        method=safe_method,
        route=safe_route,
        status_class=normalize_status_class(status_code),
    ).inc()
    HTTP_REQUEST_DURATION_SECONDS.labels(method=safe_method, route=safe_route).observe(
        max(0.0, duration_seconds)
    )


def render_metrics() -> tuple[bytes, str]:
    """Render Prometheus text exposition payload safely."""
    return generate_latest(REGISTRY), CONTENT_TYPE_LATEST
