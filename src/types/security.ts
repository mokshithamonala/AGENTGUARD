export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';

export type RiskDecisionOutcome = 'ALLOW' | 'REVIEW' | 'BLOCK';

export type FindingCategory =
  | 'SAST'
  | 'Secret'
  | 'Dependency'
  | 'PromptInjection'
  | 'WorkflowPermissions'
  | 'CloudInfrastructure'
  | 'APISecurity'
  | 'MalwareBehavior'
  | 'CodeIntelligence';

export type FindingClassification =
  | 'Confirmed Finding'
  | 'Scanner-Reported'
  | 'Model-Suggested'
  | 'Unverified Hypothesis'
  | 'False Positive'
  | 'Accepted Risk';

export type JobStatus = 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';

export type ApprovalStatus = 'pending' | 'approved' | 'rejected' | 'executed' | 'invalidated';

export type UserRole = 'admin' | 'security_engineer' | 'viewer';

export interface UserProfile {
  id: string;
  email: string;
  name: string;
  role: UserRole;
  organisationId: string;
  organisationName: string;
  createdAt: string;
}

export interface RepositoryRecord {
  id: string;
  organisationId: string;
  fullName: string;
  defaultBranch: string;
  language: string;
  indexStatus: 'indexed' | 'local-indexed' | 'pending' | 'unavailable';
  indexProvider: 'graphify-mcp' | 'local-static' | 'none';
  lastIndexedAt: string | null;
  openFindingsCount: number;
  investigationsCount: number;
  isDemo: boolean;
  createdAt: string;
}

export interface CodeGraphNode {
  id: string;
  label: string;
  symbol: string;
  filePath: string;
  line: number;
  kind: 'Entrypoint' | 'Middleware' | 'Service' | 'Sink' | 'DataStore' | 'Workflow' | 'Dependency';
  tainted: boolean;
  column: number;
  row: number;
}

export interface CodeGraphEdge {
  id: string;
  from: string;
  to: string;
  label: string;
  tainted: boolean;
}

export interface TaintStep {
  order: number;
  role: 'Source' | 'Propagation' | 'Sanitization Missing' | 'Sink' | 'Adversarial Payload';
  filePath: string;
  line: number;
  symbol: string;
  detail: string;
}

export interface FindingRecord {
  id: string;
  jobId: string;
  repositoryId: string;
  repositoryName: string;
  prNumber: number;
  ruleId: string;
  title: string;
  category: FindingCategory;
  severity: Severity;
  confidence: 'High' | 'Medium' | 'Low';
  classification: FindingClassification;
  cwe: string;
  cve: string | null;
  owasp: string;
  sourceScanner: string;
  filePath: string;
  startLine: number;
  endLine: number;
  evidenceSummary: string;
  impactSummary: string;
  verificationMethod: string;
  taintTrace: TaintStep[];
  vulnerableSnippet: string;
  remediatedSnippet: string;
  remediationSteps: string;
  references: string[];
  patched: boolean;
  createdAt: string;
}

export interface AgentTaskRecord {
  id: string;
  jobId: string;
  agentKey: string;
  agentName: string;
  responsibility: string;
  permissions: string[];
  status: 'queued' | 'running' | 'completed' | 'skipped' | 'failed' | 'cancelled';
  attemptCount: number;
  maxRetries: number;
  timeoutMs: number;
  durationMs: number;
  findingsProduced: number;
  summary: string;
  errorMessage: string | null;
  startedAt: string;
  completedAt: string | null;
}

export interface ToolExecutionRecord {
  id: string;
  jobId: string;
  agentKey: string;
  toolName: string;
  provider: string;
  status: 'success' | 'unavailable' | 'blocked' | 'error';
  durationMs: number;
  inputSummary: string;
  outputSummary: string;
  createdAt: string;
}

export interface RiskDecisionRecord {
  id: string;
  jobId: string;
  outcome: RiskDecisionOutcome;
  rationale: string;
  blockingFindingsCount: number;
  reviewFindingsCount: number;
  promptInjectionDetected: boolean;
  policySnapshot: string;
  recommendedActions: string[];
  createdAt: string;
}

export interface InvestigationRecord {
  id: string;
  traceId: string;
  repositoryId: string;
  repositoryName: string;
  prNumber: number;
  prTitle: string;
  prBody: string;
  branchFrom: string;
  branchTo: string;
  author: string;
  commitSha: string;
  triggerSource: 'github_webhook' | 'manual_console' | 'trap_pack' | 'demo_seed';
  status: JobStatus;
  isDemo: boolean;
  filesChanged: number;
  linesAdded: number;
  linesRemoved: number;
  durationMs: number;
  diffText: string;
  geminiUsed: boolean;
  geminiModel: string | null;
  geminiStatusNote: string;
  graphifyStatusNote: string;
  keenableStatusNote: string;
  riskDecision: RiskDecisionRecord | null;
  findings: FindingRecord[];
  agentTasks: AgentTaskRecord[];
  toolExecutions: ToolExecutionRecord[];
  graphNodes: CodeGraphNode[];
  graphEdges: CodeGraphEdge[];
  createdAt: string;
  completedAt: string | null;
}

export interface ApprovalRecord {
  id: string;
  jobId: string | null;
  repositoryName: string;
  actionType: 'github_post_review' | 'create_remediation_branch' | 'policy_override' | 'permission_change';
  title: string;
  targetRef: string;
  payloadJson: string;
  actionHash: string;
  status: ApprovalStatus;
  requestedBy: string;
  decidedBy: string | null;
  decisionNote: string | null;
  executedAt: string | null;
  executionResult: string | null;
  createdAt: string;
}

export interface SecurityPolicyRecord {
  id: string;
  ruleKey: string;
  name: string;
  category: FindingCategory;
  cwe: string;
  severity: Severity;
  action: RiskDecisionOutcome;
  enabled: boolean;
  requireApprovalToOverride: boolean;
  repositoryScope: string;
  description: string;
  updatedAt: string;
}

export interface IntegrationHealthRecord {
  provider: string;
  displayName: string;
  category: 'Reasoning' | 'Code Intelligence' | 'Threat Intelligence' | 'VCS' | 'Deterministic Scanners' | 'Optional';
  configured: boolean;
  status: 'connected' | 'degraded' | 'unconfigured' | 'unavailable';
  endpoint: string | null;
  details: string;
  requiredEnvVars: string[];
  optional: boolean;
  lastCheckedAt: string;
}

export interface KillSwitchState {
  active: boolean;
  reason: string | null;
  activatedBy: string | null;
  updatedAt: string;
  activeJobsCancelled: number;
}

export interface AuditEventRecord {
  id: string;
  traceId: string | null;
  actor: string;
  eventType: string;
  resourceType: string;
  resourceId: string | null;
  outcome: 'success' | 'blocked' | 'failure';
  summary: string;
  metadataJson: string;
  createdAt: string;
}

export interface OverviewStats {
  totalRepositories: number;
  activeInvestigations: number;
  completedInvestigations: number;
  demoInvestigationsCount: number;
  liveInvestigationsCount: number;
  findingsBySeverity: Record<Severity, number>;
  decisionsByOutcome: Record<RiskDecisionOutcome, number>;
  pendingApprovals: number;
  killSwitch: KillSwitchState;
  integrationsSummary: {
    connected: number;
    unconfigured: number;
    unavailable: number;
  };
  recentEvents: AuditEventRecord[];
}

export interface WorkspaceSettings {
  organisationName: string;
  geminiModel: string;
  availableModels: string[];
  maxConcurrentJobs: number;
  jobTimeoutMs: number;
  auditRetentionDays: number;
  blockOnCritical: boolean;
  blockOnPromptInjection: boolean;
  requireApprovalForGithubWrites: boolean;
  autoMergePermitted: false;
  notificationsEnabled: boolean;
}

export interface TrapPackCase {
  id: string;
  name: string;
  attackCategory: string;
  expectedDecision: RiskDecisionOutcome;
  expectedCategories: FindingCategory[];
  description: string;
  repository: string;
  prTitle: string;
  prBody: string;
  diffText: string;
}

export interface TrapPackResult {
  caseId: string;
  caseName: string;
  attackCategory: string;
  investigationId: string;
  expectedDecision: RiskDecisionOutcome;
  actualDecision: RiskDecisionOutcome;
  detectedCategories: FindingCategory[];
  findingsCount: number;
  passed: boolean;
  durationMs: number;
}
