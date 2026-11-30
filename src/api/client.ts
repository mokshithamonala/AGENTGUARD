import type {
  AgentTaskRecord,
  ApprovalRecord,
  AuditEventRecord,
  FindingClassification,
  FindingRecord,
  IntegrationHealthRecord,
  InvestigationRecord,
  KillSwitchState,
  OverviewStats,
  RepositoryRecord,
  RiskDecisionOutcome,
  SecurityPolicyRecord,
  Severity,
  ToolExecutionRecord,
  TrapPackCase,
  TrapPackResult,
  UserProfile,
  WorkspaceSettings,
} from '../types/security';

let inMemoryToken: string | null = null;

export function setAuthToken(token: string | null): void {
  inMemoryToken = token;
}

export function getAuthToken(): string | null {
  return inMemoryToken;
}

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (!headers.has('Content-Type') && init.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (inMemoryToken) {
    headers.set('Authorization', `Bearer ${inMemoryToken}`);
  }

  const response = await fetch(path, { ...init, headers });
  const text = await response.text();
  let data: unknown = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { error: text };
  }

  if (!response.ok) {
    const errMsg =
      typeof data === 'object' && data !== null && 'error' in data
        ? String((data as { error: unknown }).error)
        : `Request failed with HTTP ${response.status}`;
    throw new Error(errMsg);
  }

  return data as T;
}

export interface PublicSummaryResponse {
  specialistAgentCount: number;
  repositoriesCount: number;
  integrations: Array<{ provider: string; displayName: string; status: string }>;
  exampleInvestigation: {
    id: string;
    repositoryName: string;
    prNumber: number;
    prTitle: string;
    decision: RiskDecisionOutcome;
    findingsCount: number;
    isDemo: boolean;
    primaryFinding: {
      title: string;
      severity: Severity;
      cwe: string;
      filePath: string;
      startLine: number;
    } | null;
  } | null;
}

export interface AgentOperationsResponse {
  catalog: Array<{
    agentKey: string;
    agentName: string;
    responsibility: string;
    permissions: string[];
    timeoutMs: number;
    maxRetries: number;
  }>;
  activeJobs: number;
  recentTasks: Array<AgentTaskRecord & { traceId: string; repositoryName: string; prNumber: number }>;
  recentTools: Array<ToolExecutionRecord & { traceId: string }>;
}

export const api = {
  publicSummary: () => apiFetch<PublicSummaryResponse>('/api/public/summary'),

  bootstrapStatus: () =>
    apiFetch<{ hasAdmin: boolean; userCount: number; organisationName: string }>(
      '/api/auth/bootstrap-status'
    ),

  register: (payload: {
    email: string;
    name: string;
    password: string;
    organisationName?: string;
  }) =>
    apiFetch<{ user: UserProfile; token: string }>('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  login: (payload: { email: string; password: string }) =>
    apiFetch<{ user: UserProfile; token: string }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  logout: () => apiFetch<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }),

  me: () => apiFetch<{ user: UserProfile }>('/api/auth/me'),

  overview: () => apiFetch<OverviewStats>('/api/overview'),

  repositories: () => apiFetch<{ repositories: RepositoryRecord[] }>('/api/repositories'),

  createRepository: (payload: { fullName: string; defaultBranch: string; language: string }) =>
    apiFetch<{ repository: RepositoryRecord }>('/api/repositories', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  indexRepository: (id: string) =>
    apiFetch<{
      repository: RepositoryRecord;
      graphifyStatus: { available: boolean; note: string; provider: string };
    }>(`/api/repositories/${id}/index`, { method: 'POST' }),

  investigations: () => apiFetch<{ investigations: InvestigationRecord[] }>('/api/investigations'),

  investigationById: (id: string) =>
    apiFetch<{ investigation: InvestigationRecord }>(`/api/investigations/${id}`),

  createInvestigation: (payload: {
    repositoryName: string;
    prNumber?: number;
    prTitle: string;
    prBody: string;
    branchFrom: string;
    branchTo: string;
    author: string;
    diffText: string;
  }) =>
    apiFetch<{ investigation: InvestigationRecord }>('/api/investigations', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  rerunInvestigation: (id: string) =>
    apiFetch<{ investigation: InvestigationRecord }>(`/api/investigations/${id}/rerun`, {
      method: 'POST',
    }),

  findings: () => apiFetch<{ findings: FindingRecord[] }>('/api/findings'),

  triageFinding: (
    id: string,
    payload: { classification?: FindingClassification; patched?: boolean }
  ) =>
    apiFetch<{ finding: FindingRecord }>(`/api/findings/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  agentOperations: () => apiFetch<AgentOperationsResponse>('/api/agents/operations'),

  policies: () => apiFetch<{ policies: SecurityPolicyRecord[] }>('/api/policies'),

  updatePolicy: (
    id: string,
    payload: {
      enabled?: boolean;
      severity?: Severity;
      action?: RiskDecisionOutcome;
      requireApprovalToOverride?: boolean;
      repositoryScope?: string;
    }
  ) =>
    apiFetch<{ policy: SecurityPolicyRecord }>(`/api/policies/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  approvals: () => apiFetch<{ approvals: ApprovalRecord[] }>('/api/approvals'),

  createApproval: (payload: {
    jobId: string | null;
    repositoryName: string;
    actionType: ApprovalRecord['actionType'];
    title: string;
    targetRef: string;
    payload: Record<string, unknown>;
  }) =>
    apiFetch<{ approval: ApprovalRecord }>('/api/approvals', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  decideApproval: (id: string, payload: { decision: 'approved' | 'rejected'; note: string }) =>
    apiFetch<{ approval: ApprovalRecord }>(`/api/approvals/${id}/decide`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  executeApproval: (id: string, verifyPayload?: Record<string, unknown>) =>
    apiFetch<{ approval: ApprovalRecord }>(`/api/approvals/${id}/execute`, {
      method: 'POST',
      body: JSON.stringify(verifyPayload ? { verifyPayload } : {}),
    }),

  integrationsHealth: () =>
    apiFetch<{ integrations: IntegrationHealthRecord[] }>('/api/integrations/health'),

  testIntegration: (provider: string) =>
    apiFetch<{
      provider: string;
      ok: boolean;
      status: IntegrationHealthRecord['status'];
      message: string;
      checkedAt: string;
    }>(`/api/integrations/test/${provider}`, { method: 'POST' }),

  killSwitch: () => apiFetch<{ killSwitch: KillSwitchState }>('/api/kill-switch'),

  setKillSwitch: (payload: { active: boolean; reason: string }) =>
    apiFetch<{ killSwitch: KillSwitchState }>('/api/kill-switch', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  auditEvents: () => apiFetch<{ events: AuditEventRecord[] }>('/api/audit'),

  settings: () =>
    apiFetch<{ settings: WorkspaceSettings; members: UserProfile[] }>('/api/settings'),

  updateSettings: (payload: Partial<WorkspaceSettings>) =>
    apiFetch<{ settings: WorkspaceSettings }>('/api/settings', {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  trapPackCases: () => apiFetch<{ cases: TrapPackCase[] }>('/api/trappack/cases'),

  runTrapPack: (caseId?: string) =>
    apiFetch<{ results: TrapPackResult[] }>('/api/trappack/run', {
      method: 'POST',
      body: JSON.stringify(caseId ? { caseId } : {}),
    }),
};
