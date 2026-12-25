"""Core lifecycle and decision enums stored as validated strings in PostgreSQL."""

from enum import StrEnum


class AgentEnvironment(StrEnum):
    """Deployment environment in which a registered AI agent operates."""

    DEVELOPMENT = "development"
    STAGING = "staging"
    PRODUCTION = "production"


class AgentStatus(StrEnum):
    """Operational lifecycle status of a registered AI agent."""

    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    REVOKED = "REVOKED"


class PolicyStatus(StrEnum):
    """Activation lifecycle status of a versioned security/safety policy."""

    DRAFT = "DRAFT"
    ACTIVE = "ACTIVE"
    INACTIVE = "INACTIVE"


class APIKeyHashAlgorithm(StrEnum):
    """Approved cryptographic HMAC algorithms for storing hashed agent API keys."""

    HMAC_SHA256 = "hmac-sha256"
    HMAC_SHA512 = "hmac-sha512"


class ActionState(StrEnum):
    """Governance lifecycle state for an agent action request."""

    RECEIVED = "RECEIVED"
    VALIDATING = "VALIDATING"
    REJECTED = "REJECTED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    APPROVED = "APPROVED"
    EXECUTING = "EXECUTING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    ESCALATED = "ESCALATED"


class ExecutionState(StrEnum):
    """Side-effect lifecycle state for a logical action execution."""

    CREATED = "CREATED"
    EXECUTING = "EXECUTING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    UNKNOWN = "UNKNOWN"
    RECONCILING = "RECONCILING"
    RECOVERY_PENDING = "RECOVERY_PENDING"
    ESCALATED = "ESCALATED"


class RecoveryAction(StrEnum):
    """Safe recovery strategies determined after failure diagnosis."""

    RETRY = "RETRY"
    RECONCILE = "RECONCILE"
    COMPENSATE = "COMPENSATE"
    WAIT = "WAIT"
    ESCALATE = "ESCALATE"
    NO_ACTION = "NO_ACTION"


class ApprovalStatus(StrEnum):
    """Lifecycle status of a human approval request."""

    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    CANCELLED = "CANCELLED"


class ExecutionAttemptStatus(StrEnum):
    """Outcome status of an individual external API execution attempt."""

    STARTED = "STARTED"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    UNKNOWN = "UNKNOWN"
    TIMEOUT = "TIMEOUT"


class RecoveryDecisionStatus(StrEnum):
    """Lifecycle status of a recorded recovery decision."""

    PENDING = "PENDING"
    APPROVED = "APPROVED"
    EXECUTED = "EXECUTED"
    DENIED = "DENIED"
    CANCELLED = "CANCELLED"


class AuditActorType(StrEnum):
    """Originating actor category recorded on append-only audit events."""

    AGENT = "AGENT"
    SYSTEM = "SYSTEM"
    HUMAN = "HUMAN"
    POLICY_ENGINE = "POLICY_ENGINE"
    RECOVERY_ENGINE = "RECOVERY_ENGINE"


class PolicyEffect(StrEnum):
    """Deterministic decision produced by a matching policy."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class RiskLevel(StrEnum):
    """Configurable risk classification bucket mapped from a 0-100 risk score."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class BackgroundJobType(StrEnum):
    """Closed allowlist of durable PostgreSQL-backed background job types (Step 7F)."""

    STALE_EXECUTION_SCAN = "STALE_EXECUTION_SCAN"
    UNKNOWN_EXECUTION_RECONCILIATION = "UNKNOWN_EXECUTION_RECONCILIATION"
    APPROVAL_EXPIRATION = "APPROVAL_EXPIRATION"
    WAIT_RECOVERY = "WAIT_RECOVERY"
    WORKER_MAINTENANCE = "WORKER_MAINTENANCE"


class BackgroundJobStatus(StrEnum):
    """Explicit lifecycle states for a durable background job (Step 7F)."""

    PENDING = "PENDING"
    RUNNING = "RUNNING"
    RETRY_WAIT = "RETRY_WAIT"
    COMPLETED = "COMPLETED"
    DEAD_LETTERED = "DEAD_LETTERED"
    CANCELLED = "CANCELLED"
