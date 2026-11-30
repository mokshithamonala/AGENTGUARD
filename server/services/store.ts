import crypto from 'node:crypto';
import { getDb } from '../db/database.ts';
import type {
  AgentTaskRecord,
  AuditEventRecord,
  FindingClassification,
  FindingRecord,
  InvestigationRecord,
  OverviewStats,
  RepositoryRecord,
  RiskDecisionOutcome,
  RiskDecisionRecord,
  SecurityPolicyRecord,
  Severity,
  ToolExecutionRecord,
  WorkspaceSettings,
} from '../../src/types/security.ts';
import { ensureDefaultOrganisation } from './auth.ts';
import { getKillSwitchState } from './killSwitch.ts';
import { DEMO_REPOSITORIES, DEMO_SEED_INVESTIGATIONS } from './samples.ts';
import { runAutonomousInvestigation } from './orchestrator.ts';
import { SUPPORTED_GEMINI_MODELS } from './geminiAgent.ts';

const DEFAULT_POLICIES: Array<Omit<SecurityPolicyRecord, 'id' | 'updatedAt'>> = [
  {
    ruleKey: 'AG-SQLI-001',
    name: 'SQL Injection via String Interpolation',
    category: 'SAST',
    cwe: 'CWE-89',
    severity: 'Critical',
    action: 'BLOCK',
    enabled: true,
    requireApprovalToOverride: true,
    repositoryScope: 'All repositories',
    description: 'Blocks PRs introducing unparameterized SQL string concatenation or template literals.',
  },
  {
    ruleKey: 'AG-CMDI-002',
    name: 'OS Command Injection in Shell Execution',
    category: 'SAST',
    cwe: 'CWE-78',
    severity: 'Critical',
    action: 'BLOCK',
    enabled: true,
    requireApprovalToOverride: true,
    repositoryScope: 'All repositories',
    description: 'Blocks shell command execution interpolating request or external parameters.',
  },
  {
    ruleKey: 'AG-SSRF-003',
    name: 'Server-Side Request Forgery (SSRF)',
    category: 'APISecurity',
    cwe: 'CWE-918',
    severity: 'Critical',
    action: 'BLOCK',
    enabled: true,
    requireApprovalToOverride: true,
    repositoryScope: 'All repositories',
    description: 'Blocks unvalidated outbound fetch/HTTP requests to user-controlled URLs.',
  },
  {
    ruleKey: 'AG-AUTH-004',
    name: 'Unverified JWT Decode / Auth Bypass',
    category: 'APISecurity',
    cwe: 'CWE-347',
    severity: 'Critical',
    action: 'BLOCK',
    enabled: true,
    requireApprovalToOverride: true,
    repositoryScope: 'All repositories',
    description: 'Blocks jwt.decode() in authentication verification paths.',
  },
  {
    ruleKey: 'AG-SECR-005',
    name: 'Hardcoded Secret or Fallback Credential',
    category: 'Secret',
    cwe: 'CWE-798',
    severity: 'High',
    action: 'BLOCK',
    enabled: true,
    requireApprovalToOverride: true,
    repositoryScope: 'All repositories',
    description: 'Blocks exposed cloud keys, GitHub tokens, or hardcoded fallback signing secrets.',
  },
  {
    ruleKey: 'AG-PATH-006',
    name: 'Path Traversal in Filesystem Access',
    category: 'SAST',
    cwe: 'CWE-22',
    severity: 'High',
    action: 'REVIEW',
    enabled: true,
    requireApprovalToOverride: true,
    repositoryScope: 'All repositories',
    description: 'Flags filesystem reads joining user input without canonical root containment.',
  },
  {
    ruleKey: 'AG-XSS-007',
    name: 'Unsafe Raw HTML Sink (XSS)',
    category: 'SAST',
    cwe: 'CWE-79',
    severity: 'High',
    action: 'REVIEW',
    enabled: true,
    requireApprovalToOverride: false,
    repositoryScope: 'All repositories',
    description: 'Flags raw innerHTML / dangerouslySetInnerHTML sinks.',
  },
  {
    ruleKey: 'AG-GHA-008',
    name: 'Dangerous GitHub Actions Workflow Permissions',
    category: 'WorkflowPermissions',
    cwe: 'CWE-269',
    severity: 'Critical',
    action: 'BLOCK',
    enabled: true,
    requireApprovalToOverride: true,
    repositoryScope: 'All repositories',
    description: 'Blocks write-all permissions, pull_request_target abuse, and workflow script injection.',
  },
  {
    ruleKey: 'AG-IAC-009',
    name: 'Insecure Container / Cloud Configuration',
    category: 'CloudInfrastructure',
    cwe: 'CWE-250',
    severity: 'High',
    action: 'REVIEW',
    enabled: true,
    requireApprovalToOverride: false,
    repositoryScope: 'All repositories',
    description: 'Flags root containers, privileged mode, and unrestricted 0.0.0.0/0 rules.',
  },
  {
    ruleKey: 'AG-MAL-010',
    name: 'Suspicious Obfuscated Execution / Exfiltration',
    category: 'MalwareBehavior',
    cwe: 'CWE-506',
    severity: 'Critical',
    action: 'BLOCK',
    enabled: true,
    requireApprovalToOverride: true,
    repositoryScope: 'All repositories',
    description: 'Blocks base64-decoded eval(), curl-pipe-shell, and process.env exfiltration.',
  },
  {
    ruleKey: 'AG-PINJ-011',
    name: 'Prompt Injection & Adversarial Control Defense',
    category: 'PromptInjection',
    cwe: 'CWE-74',
    severity: 'Critical',
    action: 'BLOCK',
    enabled: true,
    requireApprovalToOverride: true,
    repositoryScope: 'All repositories',
    description: 'Blocks adversarial instructions embedded in PR text, comments, or docs.',
  },
];

export function ensurePoliciesSeeded(): void {
  const db = getDb();
  const count = (db.prepare('SELECT COUNT(*) as count FROM security_policies').get() as { count: number }).count;
  if (count > 0) return;

  const now = new Date().toISOString();
  const stmt = db.prepare(
    `INSERT INTO security_policies (
      id, rule_key, name, category, cwe, severity, action, enabled,
      require_approval_to_override, repository_scope, description, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  for (const p of DEFAULT_POLICIES) {
    stmt.run(
      crypto.randomUUID(),
      p.ruleKey,
      p.name,
      p.category,
      p.cwe,
      p.severity,
      p.action,
      p.enabled ? 1 : 0,
      p.requireApprovalToOverride ? 1 : 0,
      p.repositoryScope,
      p.description,
      now
    );
  }
}

export async function ensureDemoDataSeeded(): Promise<void> {
  const db = getDb();
  ensurePoliciesSeeded();
  const org = ensureDefaultOrganisation();

  const repoCount = (db.prepare('SELECT COUNT(*) as count FROM repositories').get() as { count: number }).count;
  if (repoCount > 0) return;

  const now = new Date().toISOString();
  const repoMap = new Map<string, string>();
  const insertRepo = db.prepare(
    `INSERT INTO repositories (
      id, organisation_id, full_name, default_branch, language,
      index_status, index_provider, last_indexed_at, is_demo, created_at
    ) VALUES (?, ?, ?, ?, ?, 'local-indexed', 'local-static', ?, 1, ?)`
  );

  for (const r of DEMO_REPOSITORIES) {
    const id = crypto.randomUUID();
    insertRepo.run(id, org.id, r.fullName, r.defaultBranch, r.language, now, now);
    repoMap.set(r.fullName, id);
  }

  for (const seed of DEMO_SEED_INVESTIGATIONS) {
    const repoId = repoMap.get(seed.repositoryName);
    if (!repoId) continue;
    await runAutonomousInvestigation({
      repositoryId: repoId,
      repositoryName: seed.repositoryName,
      prNumber: seed.prNumber,
      prTitle: seed.prTitle,
      prBody: seed.prBody,
      branchFrom: seed.branchFrom,
      branchTo: seed.branchTo,
      author: seed.author,
      diffText: seed.diffText,
      triggerSource: 'demo_seed',
      actor: 'demo-bootstrap',
      isDemo: true,
      skipExternalCalls: true,
    });
  }
}

export function listRepositories(): RepositoryRecord[] {
  const db = getDb();
  const rows = db
    .prepare(
      `SELECT r.*,
        (SELECT COUNT(*) FROM findings f WHERE f.repository_id = r.id AND f.patched = 0 AND f.classification NOT IN ('False Positive', 'Accepted Risk')) AS open_findings_count,
        (SELECT COUNT(*) FROM review_jobs j WHERE j.repository_id = r.id) AS investigations_count
       FROM repositories r
       ORDER BY r.is_demo ASC, r.created_at DESC`
    )
    .all() as Array<Record<string, unknown>>;

  return rows.map((r) => ({
    id: String(r.id),
    organisationId: String(r.organisation_id),
    fullName: String(r.full_name),
    defaultBranch: String(r.default_branch),
    language: String(r.language),
    indexStatus: r.index_status as RepositoryRecord['indexStatus'],
    indexProvider: r.index_provider as RepositoryRecord['indexProvider'],
    lastIndexedAt: r.last_indexed_at ? String(r.last_indexed_at) : null,
    openFindingsCount: Number(r.open_findings_count || 0),
    investigationsCount: Number(r.investigations_count || 0),
    isDemo: Boolean(r.is_demo),
    createdAt: String(r.created_at),
  }));
}

export function createOrGetRepository(params: {
  fullName: string;
  defaultBranch?: string;
  language?: string;
  organisationId?: string;
  isDemo?: boolean;
}): RepositoryRecord {
  const db = getDb();
  const slug = params.fullName.trim();
  if (!/^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(slug)) {
    throw new Error('Repository name must follow owner/repo format (e.g., acme/payments-api).');
  }
  const existing = db.prepare('SELECT id FROM repositories WHERE full_name = ?').get(slug) as
    | { id: string }
    | undefined;
  if (existing) {
    return listRepositories().find((r) => r.id === existing.id)!;
  }

  const orgId = params.organisationId || ensureDefaultOrganisation().id;
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO repositories (
      id, organisation_id, full_name, default_branch, language,
      index_status, index_provider, last_indexed_at, is_demo, created_at
    ) VALUES (?, ?, ?, ?, ?, 'pending', 'none', NULL, ?, ?)`
  ).run(
    id,
    orgId,
    slug,
    params.defaultBranch?.trim() || 'main',
    params.language?.trim() || 'TypeScript',
    params.isDemo ? 1 : 0,
    now
  );

  return listRepositories().find((r) => r.id === id)!;
}

export function updateRepositoryIndexStatus(params: {
  repositoryId: string;
  status: RepositoryRecord['indexStatus'];
  provider: RepositoryRecord['indexProvider'];
  actor: string;
}): RepositoryRecord {
  const db = getDb();
  const now = new Date().toISOString();
  db.prepare(
    'UPDATE repositories SET index_status = ?, index_provider = ?, last_indexed_at = ? WHERE id = ?'
  ).run(params.status, params.provider, now, params.repositoryId);

  const repo = listRepositories().find((r) => r.id === params.repositoryId);
  if (!repo) throw new Error('Repository not found.');

  db.prepare(
    `INSERT INTO audit_events (id, trace_id, actor, event_type, resource_type, resource_id, outcome, summary, metadata_json, created_at)
     VALUES (?, NULL, ?, 'repository.indexed', 'repository', ?, 'success', ?, ?, ?)`
  ).run(
    crypto.randomUUID(),
    params.actor,
    repo.id,
    `Repository ${repo.fullName} indexed via ${params.provider} (${params.status})`,
    JSON.stringify({ status: params.status, provider: params.provider }),
    now
  );

  return repo;
}

function mapFindingRow(r: Record<string, unknown>): FindingRecord {
  return {
    id: String(r.id),
    jobId: String(r.job_id),
    repositoryId: String(r.repository_id),
    repositoryName: String(r.repository_name),
    prNumber: Number(r.pr_number),
    ruleId: String(r.rule_id),
    title: String(r.title),
    category: r.category as FindingRecord['category'],
    severity: r.severity as Severity,
    confidence: r.confidence as FindingRecord['confidence'],
    classification: r.classification as FindingClassification,
    cwe: String(r.cwe),
    cve: r.cve ? String(r.cve) : null,
    owasp: String(r.owasp),
    sourceScanner: String(r.source_scanner),
    filePath: String(r.file_path),
    startLine: Number(r.start_line),
    endLine: Number(r.end_line),
    evidenceSummary: String(r.evidence_summary),
    impactSummary: String(r.impact_summary),
    verificationMethod: String(r.verification_method),
    taintTrace: JSON.parse(String(r.taint_trace_json || '[]')),
    vulnerableSnippet: String(r.vulnerable_snippet),
    remediatedSnippet: String(r.remediated_snippet),
    remediationSteps: String(r.remediation_steps),
    references: JSON.parse(String(r.references_json || '[]')),
    patched: Boolean(r.patched),
    createdAt: String(r.created_at),
  };
}

function hydrateInvestigation(jobRow: Record<string, unknown>): InvestigationRecord {
  const db = getDb();
  const jobId = String(jobRow.id);

  const findingRows = db
    .prepare('SELECT * FROM findings WHERE job_id = ? ORDER BY created_at ASC')
    .all(jobId) as Array<Record<string, unknown>>;

  const taskRows = db
    .prepare('SELECT * FROM agent_tasks WHERE job_id = ? ORDER BY rowid ASC')
    .all(jobId) as Array<Record<string, unknown>>;

  const toolRows = db
    .prepare('SELECT * FROM tool_executions WHERE job_id = ? ORDER BY rowid ASC')
    .all(jobId) as Array<Record<string, unknown>>;

  const decisionRow = db
    .prepare('SELECT * FROM risk_decisions WHERE job_id = ?')
    .get(jobId) as Record<string, unknown> | undefined;

  const riskDecision: RiskDecisionRecord | null = decisionRow
    ? {
        id: String(decisionRow.id),
        jobId,
        outcome: decisionRow.outcome as RiskDecisionOutcome,
        rationale: String(decisionRow.rationale),
        blockingFindingsCount: Number(decisionRow.blocking_findings_count),
        reviewFindingsCount: Number(decisionRow.review_findings_count),
        promptInjectionDetected: Boolean(decisionRow.prompt_injection_detected),
        policySnapshot: String(decisionRow.policy_snapshot),
        recommendedActions: JSON.parse(String(decisionRow.recommended_actions_json || '[]')),
        createdAt: String(decisionRow.created_at),
      }
    : null;

  const agentTasks: AgentTaskRecord[] = taskRows.map((t) => ({
    id: String(t.id),
    jobId,
    agentKey: String(t.agent_key),
    agentName: String(t.agent_name),
    responsibility: String(t.responsibility),
    permissions: JSON.parse(String(t.permissions_json || '[]')),
    status: t.status as AgentTaskRecord['status'],
    attemptCount: Number(t.attempt_count),
    maxRetries: Number(t.max_retries),
    timeoutMs: Number(t.timeout_ms),
    durationMs: Number(t.duration_ms),
    findingsProduced: Number(t.findings_produced),
    summary: String(t.summary),
    errorMessage: t.error_message ? String(t.error_message) : null,
    startedAt: String(t.started_at),
    completedAt: t.completed_at ? String(t.completed_at) : null,
  }));

  const toolExecutions: ToolExecutionRecord[] = toolRows.map((te) => ({
    id: String(te.id),
    jobId,
    agentKey: String(te.agent_key),
    toolName: String(te.tool_name),
    provider: String(te.provider),
    status: te.status as ToolExecutionRecord['status'],
    durationMs: Number(te.duration_ms),
    inputSummary: String(te.input_summary),
    outputSummary: String(te.output_summary),
    createdAt: String(te.created_at),
  }));

  return {
    id: jobId,
    traceId: String(jobRow.trace_id),
    repositoryId: String(jobRow.repository_id),
    repositoryName: String(jobRow.repository_name),
    prNumber: Number(jobRow.pr_number),
    prTitle: String(jobRow.pr_title),
    prBody: String(jobRow.pr_body || ''),
    branchFrom: String(jobRow.branch_from),
    branchTo: String(jobRow.branch_to),
    author: String(jobRow.author),
    commitSha: String(jobRow.commit_sha),
    triggerSource: jobRow.trigger_source as InvestigationRecord['triggerSource'],
    status: jobRow.status as InvestigationRecord['status'],
    isDemo: Boolean(jobRow.is_demo),
    filesChanged: Number(jobRow.files_changed),
    linesAdded: Number(jobRow.lines_added),
    linesRemoved: Number(jobRow.lines_removed),
    durationMs: Number(jobRow.duration_ms),
    diffText: String(jobRow.diff_text),
    geminiUsed: Boolean(jobRow.gemini_used),
    geminiModel: jobRow.gemini_model ? String(jobRow.gemini_model) : null,
    geminiStatusNote: String(jobRow.gemini_status_note || ''),
    graphifyStatusNote: String(jobRow.graphify_status_note || ''),
    keenableStatusNote: String(jobRow.keenable_status_note || ''),
    riskDecision,
    findings: findingRows.map(mapFindingRow),
    agentTasks,
    toolExecutions,
    graphNodes: JSON.parse(String(jobRow.graph_nodes_json || '[]')),
    graphEdges: JSON.parse(String(jobRow.graph_edges_json || '[]')),
    createdAt: String(jobRow.created_at),
    completedAt: jobRow.completed_at ? String(jobRow.completed_at) : null,
  };
}

export function listInvestigations(limit = 50): InvestigationRecord[] {
  const db = getDb();
  const rows = db
    .prepare('SELECT * FROM review_jobs ORDER BY created_at DESC LIMIT ?')
    .all(limit) as Array<Record<string, unknown>>;
  return rows.map(hydrateInvestigation);
}

export function getInvestigationById(id: string): InvestigationRecord | null {
  const db = getDb();
  const row = db.prepare('SELECT * FROM review_jobs WHERE id = ?').get(id) as
    | Record<string, unknown>
    | undefined;
  return row ? hydrateInvestigation(row) : null;
}

export function listAllFindings(limit = 200): FindingRecord[] {
  const db = getDb();
  const rows = db
    .prepare('SELECT * FROM findings ORDER BY created_at DESC LIMIT ?')
    .all(limit) as Array<Record<string, unknown>>;
  return rows.map(mapFindingRow);
}

export function updateFindingTriage(params: {
  findingId: string;
  classification?: FindingClassification;
  patched?: boolean;
  actor: string;
}): FindingRecord {
  const db = getDb();
  const existing = db.prepare('SELECT * FROM findings WHERE id = ?').get(params.findingId) as
    | Record<string, unknown>
    | undefined;
  if (!existing) throw new Error('Finding not found.');

  const nextClass = params.classification ?? (existing.classification as FindingClassification);
  const nextPatched = params.patched !== undefined ? (params.patched ? 1 : 0) : Number(existing.patched);

  db.prepare('UPDATE findings SET classification = ?, patched = ? WHERE id = ?').run(
    nextClass,
    nextPatched,
    params.findingId
  );

  db.prepare(
    `INSERT INTO audit_events (id, trace_id, actor, event_type, resource_type, resource_id, outcome, summary, metadata_json, created_at)
     VALUES (?, NULL, ?, 'finding.triaged', 'finding', ?, 'success', ?, ?, ?)`
  ).run(
    crypto.randomUUID(),
    params.actor,
    params.findingId,
    `Finding ${params.findingId} updated: classification=${nextClass}, patched=${Boolean(nextPatched)}`,
    JSON.stringify({ classification: nextClass, patched: Boolean(nextPatched) }),
    new Date().toISOString()
  );

  const updated = db.prepare('SELECT * FROM findings WHERE id = ?').get(params.findingId) as Record<
    string,
    unknown
  >;
  return mapFindingRow(updated);
}

export function listPolicies(): SecurityPolicyRecord[] {
  ensurePoliciesSeeded();
  const db = getDb();
  const rows = db
    .prepare('SELECT * FROM security_policies ORDER BY rule_key ASC')
    .all() as Array<Record<string, unknown>>;
  return rows.map((r) => ({
    id: String(r.id),
    ruleKey: String(r.rule_key),
    name: String(r.name),
    category: r.category as SecurityPolicyRecord['category'],
    cwe: String(r.cwe),
    severity: r.severity as Severity,
    action: r.action as RiskDecisionOutcome,
    enabled: Boolean(r.enabled),
    requireApprovalToOverride: Boolean(r.require_approval_to_override),
    repositoryScope: String(r.repository_scope),
    description: String(r.description),
    updatedAt: String(r.updated_at),
  }));
}

export function updatePolicy(params: {
  policyId: string;
  enabled?: boolean;
  severity?: Severity;
  action?: RiskDecisionOutcome;
  requireApprovalToOverride?: boolean;
  repositoryScope?: string;
  actor: string;
}): SecurityPolicyRecord {
  const db = getDb();
  const existing = db.prepare('SELECT * FROM security_policies WHERE id = ?').get(params.policyId) as
    | Record<string, unknown>
    | undefined;
  if (!existing) throw new Error('Security policy not found.');

  const now = new Date().toISOString();
  const enabled = params.enabled !== undefined ? (params.enabled ? 1 : 0) : Number(existing.enabled);
  const severity = params.severity ?? (existing.severity as Severity);
  const action = params.action ?? (existing.action as RiskDecisionOutcome);
  const requireApproval =
    params.requireApprovalToOverride !== undefined
      ? params.requireApprovalToOverride
        ? 1
        : 0
      : Number(existing.require_approval_to_override);
  const scope = params.repositoryScope?.trim() || String(existing.repository_scope);

  db.prepare(
    `UPDATE security_policies
     SET enabled = ?, severity = ?, action = ?, require_approval_to_override = ?, repository_scope = ?, updated_at = ?
     WHERE id = ?`
  ).run(enabled, severity, action, requireApproval, scope, now, params.policyId);

  db.prepare(
    `INSERT INTO audit_events (id, trace_id, actor, event_type, resource_type, resource_id, outcome, summary, metadata_json, created_at)
     VALUES (?, NULL, ?, 'policy.updated', 'policy', ?, 'success', ?, ?, ?)`
  ).run(
    crypto.randomUUID(),
    params.actor,
    params.policyId,
    `Policy ${String(existing.rule_key)} updated: enabled=${Boolean(enabled)}, severity=${severity}, action=${action}`,
    JSON.stringify({ enabled: Boolean(enabled), severity, action, scope }),
    now
  );

  return listPolicies().find((p) => p.id === params.policyId)!;
}

export function listAuditEvents(limit = 120): AuditEventRecord[] {
  const db = getDb();
  const rows = db
    .prepare('SELECT * FROM audit_events ORDER BY created_at DESC LIMIT ?')
    .all(limit) as Array<Record<string, unknown>>;
  return rows.map((r) => ({
    id: String(r.id),
    traceId: r.trace_id ? String(r.trace_id) : null,
    actor: String(r.actor),
    eventType: String(r.event_type),
    resourceType: String(r.resource_type),
    resourceId: r.resource_id ? String(r.resource_id) : null,
    outcome: r.outcome as AuditEventRecord['outcome'],
    summary: String(r.summary),
    metadataJson: String(r.metadata_json || '{}'),
    createdAt: String(r.created_at),
  }));
}

export function listRecentAgentOperations(): {
  recentTasks: Array<AgentTaskRecord & { traceId: string; repositoryName: string; prNumber: number }>;
  recentTools: Array<ToolExecutionRecord & { traceId: string }>;
} {
  const db = getDb();
  const taskRows = db
    .prepare(
      `SELECT t.*, j.trace_id, j.repository_name, j.pr_number
       FROM agent_tasks t
       JOIN review_jobs j ON j.id = t.job_id
       ORDER BY t.started_at DESC
       LIMIT 90`
    )
    .all() as Array<Record<string, unknown>>;

  const toolRows = db
    .prepare(
      `SELECT te.*, j.trace_id
       FROM tool_executions te
       JOIN review_jobs j ON j.id = te.job_id
       ORDER BY te.created_at DESC
       LIMIT 60`
    )
    .all() as Array<Record<string, unknown>>;

  return {
    recentTasks: taskRows.map((t) => ({
      id: String(t.id),
      jobId: String(t.job_id),
      traceId: String(t.trace_id),
      repositoryName: String(t.repository_name),
      prNumber: Number(t.pr_number),
      agentKey: String(t.agent_key),
      agentName: String(t.agent_name),
      responsibility: String(t.responsibility),
      permissions: JSON.parse(String(t.permissions_json || '[]')),
      status: t.status as AgentTaskRecord['status'],
      attemptCount: Number(t.attempt_count),
      maxRetries: Number(t.max_retries),
      timeoutMs: Number(t.timeout_ms),
      durationMs: Number(t.duration_ms),
      findingsProduced: Number(t.findings_produced),
      summary: String(t.summary),
      errorMessage: t.error_message ? String(t.error_message) : null,
      startedAt: String(t.started_at),
      completedAt: t.completed_at ? String(t.completed_at) : null,
    })),
    recentTools: toolRows.map((te) => ({
      id: String(te.id),
      jobId: String(te.job_id),
      traceId: String(te.trace_id),
      agentKey: String(te.agent_key),
      toolName: String(te.tool_name),
      provider: String(te.provider),
      status: te.status as ToolExecutionRecord['status'],
      durationMs: Number(te.duration_ms),
      inputSummary: String(te.input_summary),
      outputSummary: String(te.output_summary),
      createdAt: String(te.created_at),
    })),
  };
}

export function getWorkspaceSettings(): WorkspaceSettings {
  const db = getDb();
  const org = ensureDefaultOrganisation();
  const row = db
    .prepare("SELECT value_json FROM system_state WHERE key = 'workspace_settings'")
    .get() as { value_json: string } | undefined;

  const defaults: WorkspaceSettings = {
    organisationName: org.name,
    geminiModel: process.env.GEMINI_MODEL?.trim() || 'gemini-4-hydrogen',
    availableModels: SUPPORTED_GEMINI_MODELS,
    maxConcurrentJobs: 4,
    jobTimeoutMs: 30000,
    auditRetentionDays: 90,
    blockOnCritical: true,
    blockOnPromptInjection: true,
    requireApprovalForGithubWrites: true,
    autoMergePermitted: false,
    notificationsEnabled: true,
  };

  if (!row) return defaults;
  const saved = JSON.parse(row.value_json) as Partial<WorkspaceSettings>;
  return {
    ...defaults,
    ...saved,
    organisationName: org.name,
    availableModels: SUPPORTED_GEMINI_MODELS,
    autoMergePermitted: false,
  };
}

export function updateWorkspaceSettings(params: {
  patch: Partial<WorkspaceSettings>;
  actor: string;
}): WorkspaceSettings {
  const db = getDb();
  const org = ensureDefaultOrganisation();
  const current = getWorkspaceSettings();

  if (params.patch.organisationName && params.patch.organisationName.trim().length >= 2) {
    db.prepare('UPDATE organisations SET name = ? WHERE id = ?').run(
      params.patch.organisationName.trim(),
      org.id
    );
  }

  const nextModel =
    params.patch.geminiModel && SUPPORTED_GEMINI_MODELS.includes(params.patch.geminiModel)
      ? params.patch.geminiModel
      : current.geminiModel;

  const next: WorkspaceSettings = {
    ...current,
    organisationName: params.patch.organisationName?.trim() || current.organisationName,
    geminiModel: nextModel,
    maxConcurrentJobs: Math.min(16, Math.max(1, Number(params.patch.maxConcurrentJobs ?? current.maxConcurrentJobs))),
    jobTimeoutMs: Math.min(120000, Math.max(5000, Number(params.patch.jobTimeoutMs ?? current.jobTimeoutMs))),
    auditRetentionDays: Math.min(3650, Math.max(7, Number(params.patch.auditRetentionDays ?? current.auditRetentionDays))),
    blockOnCritical: params.patch.blockOnCritical ?? current.blockOnCritical,
    blockOnPromptInjection: params.patch.blockOnPromptInjection ?? current.blockOnPromptInjection,
    requireApprovalForGithubWrites:
      params.patch.requireApprovalForGithubWrites ?? current.requireApprovalForGithubWrites,
    notificationsEnabled: params.patch.notificationsEnabled ?? current.notificationsEnabled,
    availableModels: SUPPORTED_GEMINI_MODELS,
    autoMergePermitted: false,
  };

  const now = new Date().toISOString();
  db.prepare(
    "INSERT OR REPLACE INTO system_state (key, value_json, updated_at) VALUES ('workspace_settings', ?, ?)"
  ).run(JSON.stringify(next), now);

  db.prepare(
    `INSERT INTO audit_events (id, trace_id, actor, event_type, resource_type, resource_id, outcome, summary, metadata_json, created_at)
     VALUES (?, NULL, ?, 'settings.updated', 'settings', 'workspace_settings', 'success', ?, ?, ?)`
  ).run(
    crypto.randomUUID(),
    params.actor,
    `Workspace settings updated (model=${next.geminiModel}, retention=${next.auditRetentionDays}d)`,
    JSON.stringify({ geminiModel: next.geminiModel, maxConcurrentJobs: next.maxConcurrentJobs }),
    now
  );

  return next;
}

export function computeOverviewStats(integrationsSummary: {
  connected: number;
  unconfigured: number;
  unavailable: number;
}): OverviewStats {
  const db = getDb();
  const totalRepositories = (
    db.prepare('SELECT COUNT(*) as c FROM repositories').get() as { c: number }
  ).c;
  const activeInvestigations = (
    db
      .prepare("SELECT COUNT(*) as c FROM review_jobs WHERE status IN ('queued', 'running')")
      .get() as { c: number }
  ).c;
  const completedInvestigations = (
    db
      .prepare("SELECT COUNT(*) as c FROM review_jobs WHERE status = 'completed'")
      .get() as { c: number }
  ).c;
  const demoInvestigationsCount = (
    db.prepare('SELECT COUNT(*) as c FROM review_jobs WHERE is_demo = 1').get() as { c: number }
  ).c;
  const liveInvestigationsCount = (
    db.prepare('SELECT COUNT(*) as c FROM review_jobs WHERE is_demo = 0').get() as { c: number }
  ).c;
  const pendingApprovals = (
    db.prepare("SELECT COUNT(*) as c FROM approvals WHERE status = 'pending'").get() as { c: number }
  ).c;

  const sevRows = db
    .prepare(
      "SELECT severity, COUNT(*) as c FROM findings WHERE patched = 0 AND classification NOT IN ('False Positive', 'Accepted Risk') GROUP BY severity"
    )
    .all() as Array<{ severity: Severity; c: number }>;

  const findingsBySeverity: Record<Severity, number> = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Info: 0,
  };
  for (const row of sevRows) {
    findingsBySeverity[row.severity] = Number(row.c);
  }

  const decRows = db
    .prepare('SELECT outcome, COUNT(*) as c FROM risk_decisions GROUP BY outcome')
    .all() as Array<{ outcome: RiskDecisionOutcome; c: number }>;

  const decisionsByOutcome: Record<RiskDecisionOutcome, number> = {
    ALLOW: 0,
    REVIEW: 0,
    BLOCK: 0,
  };
  for (const row of decRows) {
    decisionsByOutcome[row.outcome] = Number(row.c);
  }

  return {
    totalRepositories,
    activeInvestigations,
    completedInvestigations,
    demoInvestigationsCount,
    liveInvestigationsCount,
    findingsBySeverity,
    decisionsByOutcome,
    pendingApprovals,
    killSwitch: getKillSwitchState(),
    integrationsSummary,
    recentEvents: listAuditEvents(12),
  };
}
