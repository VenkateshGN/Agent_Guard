import { apiGet, buildQueryString } from "./client";
import type {
  ActionState,
  AgentEnvironment,
  AgentStatus,
  ApprovalStatus,
  AuditActorType,
  DashboardActionDetailResponse,
  DashboardActionItem,
  DashboardAgentDetailResponse,
  DashboardAgentItem,
  DashboardApprovalItem,
  DashboardAuditEventItem,
  DashboardDiagnosisResponse,
  DashboardExecutionDetailResponse,
  DashboardExecutionSummary,
  DashboardOverviewResponse,
  DashboardRecoveryDecisionDetailResponse,
  DashboardRecoveryDecisionItem,
  ExecutionState,
  HealthResponse,
  PaginatedResponse,
  RecoveryAction,
  RecoveryDecisionStatus,
  ReviewerCredentials,
} from "./types";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isPaginatedResponse<T>(data: unknown): data is PaginatedResponse<T> {
  return (
    isRecord(data) &&
    Array.isArray(data.items) &&
    typeof data.total === "number" &&
    typeof data.limit === "number" &&
    typeof data.offset === "number"
  );
}

function isOverviewResponse(data: unknown): data is DashboardOverviewResponse {
  return (
    isRecord(data) &&
    typeof data.total_agents === "number" &&
    typeof data.active_agents === "number" &&
    typeof data.total_actions === "number" &&
    typeof data.successful_executions === "number" &&
    typeof data.failed_executions === "number" &&
    typeof data.unknown_executions === "number" &&
    typeof data.pending_recovery_decisions === "number"
  );
}

export interface AgentListParams {
  limit?: number;
  offset?: number;
  search?: string;
  status?: AgentStatus | "";
  environment?: AgentEnvironment | "";
}

export interface ActionListParams {
  limit?: number;
  offset?: number;
  agent_id?: string;
  action_type?: string;
  status?: ActionState | "";
  correlation_id?: string;
  created_from?: string;
  created_to?: string;
}

export interface ApprovalListParams {
  limit?: number;
  offset?: number;
  status?: ApprovalStatus | "";
  action_id?: string;
  created_from?: string;
  created_to?: string;
}

export interface ExecutionListParams {
  limit?: number;
  offset?: number;
  status?: ExecutionState | "";
  agent_id?: string;
  action_id?: string;
  created_from?: string;
  created_to?: string;
}

export interface RecoveryListParams {
  limit?: number;
  offset?: number;
  recovery_action?: RecoveryAction | "";
  status?: RecoveryDecisionStatus | "";
  execution_id?: string;
  created_from?: string;
  created_to?: string;
}

export interface AuditListParams {
  limit?: number;
  offset?: number;
  event_type?: string;
  actor_type?: AuditActorType | "";
  action_id?: string;
  execution_id?: string;
  created_from?: string;
  created_to?: string;
}

export const dashboardApi = {
  getHealth: (signal?: AbortSignal) => apiGet<HealthResponse>("/health", { signal }),

  getReady: (signal?: AbortSignal) => apiGet<HealthResponse>("/ready", { signal }),

  getOverview: (credentials: ReviewerCredentials, signal?: AbortSignal) =>
    apiGet<DashboardOverviewResponse>(
      "/api/v1/dashboard/overview",
      { credentials, signal },
      isOverviewResponse,
    ),

  listAgents: (
    credentials: ReviewerCredentials,
    params: AgentListParams,
    signal?: AbortSignal,
  ) =>
    apiGet<PaginatedResponse<DashboardAgentItem>>(
      `/api/v1/dashboard/agents${buildQueryString({ ...params })}`,
      { credentials, signal },
      isPaginatedResponse<DashboardAgentItem>,
    ),

  getAgentDetail: (credentials: ReviewerCredentials, agentId: string, signal?: AbortSignal) =>
    apiGet<DashboardAgentDetailResponse>(
      `/api/v1/dashboard/agents/${encodeURIComponent(agentId)}`,
      { credentials, signal },
    ),

  listActions: (
    credentials: ReviewerCredentials,
    params: ActionListParams,
    signal?: AbortSignal,
  ) =>
    apiGet<PaginatedResponse<DashboardActionItem>>(
      `/api/v1/dashboard/actions${buildQueryString({ ...params })}`,
      { credentials, signal },
      isPaginatedResponse<DashboardActionItem>,
    ),

  getActionDetail: (credentials: ReviewerCredentials, actionId: string, signal?: AbortSignal) =>
    apiGet<DashboardActionDetailResponse>(
      `/api/v1/dashboard/actions/${encodeURIComponent(actionId)}`,
      { credentials, signal },
    ),

  listApprovals: (
    credentials: ReviewerCredentials,
    params: ApprovalListParams,
    signal?: AbortSignal,
  ) =>
    apiGet<PaginatedResponse<DashboardApprovalItem>>(
      `/api/v1/dashboard/approvals${buildQueryString({ ...params })}`,
      { credentials, signal },
      isPaginatedResponse<DashboardApprovalItem>,
    ),

  listExecutions: (
    credentials: ReviewerCredentials,
    params: ExecutionListParams,
    signal?: AbortSignal,
  ) =>
    apiGet<PaginatedResponse<DashboardExecutionSummary>>(
      `/api/v1/dashboard/executions${buildQueryString({ ...params })}`,
      { credentials, signal },
      isPaginatedResponse<DashboardExecutionSummary>,
    ),

  getExecutionDetail: (
    credentials: ReviewerCredentials,
    executionId: string,
    signal?: AbortSignal,
  ) =>
    apiGet<DashboardExecutionDetailResponse>(
      `/api/v1/dashboard/executions/${encodeURIComponent(executionId)}`,
      { credentials, signal },
    ),

  getExecutionDiagnosis: (
    credentials: ReviewerCredentials,
    executionId: string,
    signal?: AbortSignal,
  ) =>
    apiGet<DashboardDiagnosisResponse>(
      `/api/v1/dashboard/executions/${encodeURIComponent(executionId)}/diagnosis`,
      { credentials, signal },
    ),

  listRecoveryDecisions: (
    credentials: ReviewerCredentials,
    params: RecoveryListParams,
    signal?: AbortSignal,
  ) =>
    apiGet<PaginatedResponse<DashboardRecoveryDecisionItem>>(
      `/api/v1/dashboard/recovery-decisions${buildQueryString({ ...params })}`,
      { credentials, signal },
      isPaginatedResponse<DashboardRecoveryDecisionItem>,
    ),

  getRecoveryDecisionDetail: (
    credentials: ReviewerCredentials,
    decisionId: string,
    signal?: AbortSignal,
  ) =>
    apiGet<DashboardRecoveryDecisionDetailResponse>(
      `/api/v1/dashboard/recovery-decisions/${encodeURIComponent(decisionId)}`,
      { credentials, signal },
    ),

  listAuditEvents: (
    credentials: ReviewerCredentials,
    params: AuditListParams,
    signal?: AbortSignal,
  ) =>
    apiGet<PaginatedResponse<DashboardAuditEventItem>>(
      `/api/v1/dashboard/audit-events${buildQueryString({ ...params })}`,
      { credentials, signal },
      isPaginatedResponse<DashboardAuditEventItem>,
    ),
};
