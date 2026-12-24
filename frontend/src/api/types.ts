// Exact TypeScript mirrors of app/core/enums.py, app/modules/diagnosis/schemas.py,
// and app/modules/dashboard/schemas.py. Do not invent fields not returned by the backend.

export type AgentEnvironment = "development" | "staging" | "production";
export type AgentStatus = "ACTIVE" | "SUSPENDED" | "REVOKED";

export type ActionState =
  | "RECEIVED"
  | "VALIDATING"
  | "REJECTED"
  | "AWAITING_APPROVAL"
  | "APPROVED"
  | "EXECUTING"
  | "COMPLETED"
  | "FAILED"
  | "ESCALATED";

export type ApprovalStatus = "PENDING" | "APPROVED" | "REJECTED" | "EXPIRED" | "CANCELLED";

export type ExecutionState =
  | "CREATED"
  | "EXECUTING"
  | "SUCCEEDED"
  | "FAILED"
  | "UNKNOWN"
  | "RECONCILING"
  | "RECOVERY_PENDING"
  | "ESCALATED";

export type ExecutionAttemptStatus = "STARTED" | "SUCCEEDED" | "FAILED" | "UNKNOWN" | "TIMEOUT";

export type RecoveryAction =
  | "RETRY"
  | "RECONCILE"
  | "COMPENSATE"
  | "WAIT"
  | "ESCALATE"
  | "NO_ACTION";

export type RecoveryDecisionStatus =
  | "PENDING"
  | "APPROVED"
  | "EXECUTED"
  | "DENIED"
  | "CANCELLED";

export type AuditActorType = "AGENT" | "SYSTEM" | "HUMAN" | "POLICY_ENGINE" | "RECOVERY_ENGINE";
export type RiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type FailureCategory =
  | "AUTHENTICATION_FAILURE"
  | "AUTHORIZATION_FAILURE"
  | "VALIDATION_FAILURE"
  | "RATE_LIMITED"
  | "PROVIDER_UNAVAILABLE"
  | "NETWORK_TIMEOUT"
  | "CONNECTION_FAILURE"
  | "BUSINESS_REJECTION"
  | "VERIFICATION_DISCREPANCY"
  | "UNKNOWN_FAILURE";

export type FailureSeverity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type FailureCertainty =
  | "CONFIRMED_NO_SIDE_EFFECT"
  | "POTENTIALLY_EXECUTED"
  | "CONFIRMED_EXECUTED_INCONSISTENT"
  | "INSUFFICIENT_EVIDENCE";

export type VerificationStatus =
  | "VERIFIED"
  | "DISCREPANCY"
  | "INDETERMINATE"
  | "UNVERIFIED"
  | "NOT_APPLICABLE";

export interface ReviewerCredentials {
  reviewerKey: string;
  reviewerId: string;
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface DashboardOverviewResponse {
  total_agents: number;
  active_agents: number;
  inactive_agents: number;
  total_actions: number;
  actions_awaiting_approval: number;
  actions_approved: number;
  actions_rejected: number;
  actions_executing: number;
  actions_escalated: number;
  successful_executions: number;
  failed_executions: number;
  unknown_executions: number;
  pending_recovery_decisions: number;
}

export interface DashboardAgentItem {
  id: string;
  name: string;
  environment: AgentEnvironment;
  status: AgentStatus;
  created_at: string;
  updated_at: string;
}

export interface DashboardAgentStats {
  total_actions: number;
  actions_awaiting_approval: number;
  actions_escalated: number;
  successful_executions: number;
  failed_executions: number;
  unknown_executions: number;
  pending_recovery_decisions: number;
}

export interface DashboardAgentDetailResponse {
  agent: DashboardAgentItem;
  stats: DashboardAgentStats;
}

export interface DashboardActionItem {
  id: string;
  agent_id: string;
  agent_name: string;
  action_type: string;
  name: string;
  status: ActionState;
  correlation_id: string;
  created_at: string;
  updated_at: string;
}

export interface DashboardAuditRef {
  id: string;
  event_type: string;
  actor_type: AuditActorType;
  actor_id: string | null;
  created_at: string;
}

export interface DashboardApprovalItem {
  id: string;
  action_id: string;
  status: ApprovalStatus;
  created_at: string;
  expires_at: string | null;
  decided_at: string | null;
  approver_id: string | null;
}

export interface DashboardRiskSummary {
  id: string;
  risk_score: number;
  risk_level: RiskLevel;
  evaluated_policy_version: number | null;
  created_at: string;
}

export interface DashboardPolicySummary {
  final_effect: string | null;
  reason_code: string | null;
  winning_policy_version: number | null;
  evaluated_policy_count: number | null;
}

export interface DashboardExecutionSummary {
  id: string;
  action_id: string;
  agent_id: string;
  status: ExecutionState;
  attempt_count: number;
  external_reference: string | null;
  created_at: string;
  completed_at: string | null;
  verified_at: string | null;
}

export interface DashboardActionDetailResponse {
  action: DashboardActionItem;
  description: string | null;
  evaluation_status: string;
  policy: DashboardPolicySummary | null;
  risk_assessment: DashboardRiskSummary | null;
  approval: DashboardApprovalItem | null;
  execution: DashboardExecutionSummary | null;
  audit_events: DashboardAuditRef[];
}

export interface DashboardAttemptItem {
  id: string;
  attempt_number: number;
  status: ExecutionAttemptStatus;
  error_type: string | null;
  external_reference: string | null;
  started_at: string;
  completed_at: string | null;
}

export interface DashboardRecoveryDecisionItem {
  id: string;
  execution_id: string;
  recovery_action: RecoveryAction;
  status: RecoveryDecisionStatus;
  reason: string;
  decided_by: string | null;
  created_at: string;
  decided_at: string | null;
  updated_at: string;
}

export interface DashboardRecoveryDecisionDetailResponse {
  decision: DashboardRecoveryDecisionItem;
  action_id: string;
  diagnosis_category: string | null;
  diagnosis_certainty: string | null;
  risk_level: string | null;
  is_financial: boolean | null;
  requires_human_approval: boolean | null;
  max_total_attempts: number | null;
  current_attempt_count: number | null;
  eligibility_reason_codes: string[];
  earliest_retry_at: string | null;
}

export interface EvidenceItem {
  source: string;
  code: string;
  detail: string;
}

export interface DashboardDiagnosisResponse {
  execution_id: string;
  action_id: string;
  category: FailureCategory;
  severity: FailureSeverity;
  certainty: FailureCertainty;
  may_have_executed: boolean;
  summary: string;
  evidence: EvidenceItem[];
  suggested_next_step: string;
  latest_attempt_number: number | null;
  diagnosed_at: string;
}

export interface DashboardExecutionDetailResponse {
  execution: DashboardExecutionSummary;
  verification_status: VerificationStatus | string;
  attempts: DashboardAttemptItem[];
  diagnosis: DashboardDiagnosisResponse | null;
  recovery_decisions: DashboardRecoveryDecisionItem[];
  audit_events: DashboardAuditRef[];
}

export interface DashboardAuditEventItem {
  id: string;
  event_type: string;
  actor_type: AuditActorType;
  actor_id: string | null;
  action_id: string | null;
  execution_id: string | null;
  created_at: string;
  event_data: Record<string, unknown>;
}

export interface HealthResponse {
  status: string;
  service?: string;
  version?: string;
  environment?: string;
}
